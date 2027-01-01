#define _GNU_SOURCE
/* Experimental Linux runner for generated OCI profiles only.
 * `runner CONFIG` runs the profile process once. `runner --serve FD CONFIG`
 * keeps one sandbox, starts with that process, then serves one request at a
 * time from SOCK_SEQPACKET FD (see serve()).
 * `runner --staged-project CONFIG` admits a project mount at a path other than
 * its source, which must be a private directory (see private_directory()). */
#include <endian.h> /* htole32: the session status wire is little-endian */
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/openat2.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t child_pid = -1;
static volatile sig_atomic_t interrupted;
static void fail(const char *s) {
  if (fprintf(stderr, "rebrew-unshare: %s: %s\n", s, strerror(errno)) < 0) {
    _exit(125);
  }
  exit(125);
}
static void reject(const char *s) {
  if (fprintf(stderr, "rebrew-unshare: unsupported/invalid %s\n", s) < 0) {
    _exit(125);
  }
  exit(125);
}
static json_object *field(json_object *o, const char *k) {
  json_object *v = NULL;
  if (!json_object_object_get_ex(o, k, &v)) {
    reject(k);
  }
  return v;
}
static const char *string(json_object *v) {
  if (!json_object_is_type(v, json_type_string)) {
    reject("string");
  }
  const char *s = json_object_get_string(v);
  if (strlen(s) != (size_t)json_object_get_string_len(v)) {
    reject("embedded NUL");
  }
  return s;
}
static const char *strfield(json_object *o, const char *k) {
  return string(field(o, k));
}
static void keys(json_object *o, const char *allowed) {
  if (!json_object_is_type(o, json_type_object)) {
    reject("object");
  }
  json_object_object_foreach(o, key, value) {
    (void)value;
    char match[128];
    if (snprintf(match, sizeof(match), "|%s|", key) >= (int)sizeof(match) ||
        !strstr(allowed, match)) {
      reject(key);
    }
  }
}
static void absolute(const char *p) {
  if (p[0] != '/') {
    reject("absolute path");
  }
  for (const char *s = p + 1; *s;) {
    while (*s == '/') {
      s++;
    }
    if (!*s) {
      break;
    }
    const char *end = s;
    while (*end && *end != '/') {
      end++;
    }
    if (end - s == 2 && s[0] == '.' && s[1] == '.') {
      reject("parent traversal");
    }
    s = end;
  }
}
static char **strings(json_object *a) {
  if (!json_object_is_type(a, json_type_array) ||
      json_object_array_length(a) > 4096) {
    reject("string array");
  }
  size_t n = json_object_array_length(a);
  char **out = calloc(n + 1, sizeof(char *));
  if (!out) {
    fail("calloc");
  }
  for (size_t i = 0; i < n; i++) {
    out[i] = (char *)string(json_object_array_get_idx(a, i));
  }
  return out;
}
static void write_all(int fd, const void *v, size_t n) {
  const char *p = v;
  while (n) {
    ssize_t k = write(fd, p, n);
    if (k < 0 && errno == EINTR) {
      continue;
    }
    if (k <= 0) {
      fail("write");
    }
    p += k;
    n -= (size_t)k;
  }
}
static void write_file(const char *path, const char *s) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) {
    fail(path);
  }
  write_all(fd, s, strlen(s));
  if (close(fd)) {
    fail("close");
  }
}
static int wait_child(pid_t pid) {
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      fail("waitpid");
    }
  }
  return interrupted         ? 128 + interrupted
         : WIFEXITED(status) ? WEXITSTATUS(status)
                             : 128 + WTERMSIG(status);
}
static void stop_child(int sig) {
  interrupted = sig;
  if (child_pid > 0) {
    kill(child_pid, SIGKILL);
  }
}
static int namespace_flag(const char *s) {
  if (!strcmp(s, "mount")) {
    return CLONE_NEWNS;
  }
  if (!strcmp(s, "network")) {
    return CLONE_NEWNET;
  }
  if (!strcmp(s, "ipc")) {
    return CLONE_NEWIPC;
  }
  if (!strcmp(s, "uts")) {
    return CLONE_NEWUTS;
  }
  if (!strcmp(s, "user")) {
    return CLONE_NEWUSER;
  }
  if (!strcmp(s, "pid")) {
    return CLONE_NEWPID;
  }
  if (!strcmp(s, "cgroup")) {
    return CLONE_NEWCGROUP;
  }
  reject("namespace");
  return 0;
}
/* A staged project's source: reached without a symlink, owned by the caller
 * and closed to every other user. */
static void private_directory(const char *path) {
  char resolved[PATH_MAX];
  struct stat st;
  if (!realpath(path, resolved) || strcmp(path, resolved) || lstat(path, &st) ||
      !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
      ((unsigned)st.st_mode & 07777U) != 0700U) {
    reject("staged project source (requires a private directory)");
  }
}
static json_object *validate_config(json_object *cfg, bool staged_project) {
  if (!cfg) {
    reject("config.json");
  }
  keys(cfg,
       "|ociVersion||process||root||hostname||mounts||linux||annotations|");
  if (strcmp(strfield(cfg, "ociVersion"), "1.0.0")) {
    reject("OCI version");
  }
  json_object *p = field(cfg, "process"), *root = field(cfg, "root"),
              *linux_cfg = field(cfg, "linux");
  keys(p, "|terminal||user||args||env||cwd||capabilities||rlimits||"
          "noNewPrivileges|");
  if (json_object_get_boolean(field(p, "terminal")) ||
      !json_object_get_boolean(field(p, "noNewPrivileges"))) {
    reject("terminal/noNewPrivileges");
  }
  json_object *u = field(p, "user");
  keys(u, "|uid||gid|");
  /* get_int64, not get_int: uid 4294968296 (= 2^32+1000) truncates to
   * 1000 in the 32-bit getter and would pass as the required identity. */
  if (json_object_get_int64(field(u, "uid")) != 1000 ||
      json_object_get_int64(field(u, "gid")) != 1000) {
    reject("process uid/gid (requires 1000)");
  }
  char **argv = strings(field(p, "args"));
  if (!argv[0]) {
    reject("empty argv");
  }
  absolute(argv[0]);
  free(argv);
  char **env = strings(field(p, "env"));
  for (size_t i = 0; env[i]; i++) {
    if (!strchr(env[i], '=')) {
      reject("environment");
    }
  }
  free(env);
  absolute(strfield(p, "cwd"));
  json_object *caps = field(p, "capabilities");
  keys(caps, "|bounding||effective||inheritable||permitted||ambient|");
  json_object_object_foreach(caps, k, v) {
    (void)k;
    if (!json_object_is_type(v, json_type_array) ||
        json_object_array_length(v)) {
      reject("nonempty capabilities");
    }
  }
  json_object *limits = field(p, "rlimits");
  if (!json_object_is_type(limits, json_type_array)) {
    reject("rlimits");
  }
  for (size_t i = 0; i < json_object_array_length(limits); i++) {
    json_object *r = json_object_array_get_idx(limits, i);
    keys(r, "|type||hard||soft|");
    if (strcmp(strfield(r, "type"), "RLIMIT_NOFILE")) {
      reject("rlimit type");
    }
    int64_t hard = json_object_get_int64(field(r, "hard")),
            soft = json_object_get_int64(field(r, "soft"));
    if (soft < 1 || hard < soft || hard > 1048576) {
      reject("rlimit bounds");
    }
  }
  keys(root, "|path||readonly|");
  if (!json_object_get_boolean(field(root, "readonly"))) {
    reject("writable rootfs");
  }
  (void)strfield(root, "path");
  keys(linux_cfg,
       "|namespaces||uidMappings||gidMappings||maskedPaths||readonlyPaths|");
  const char *mapping_keys[] = {"uidMappings", "gidMappings"};
  for (int i = 0; i < 2; i++) {
    json_object *a = field(linux_cfg, mapping_keys[i]);
    if (!json_object_is_type(a, json_type_array) ||
        json_object_array_length(a) != 1) {
      reject("id mapping count");
    }
    json_object *m = json_object_array_get_idx(a, 0);
    keys(m, "|containerID||hostID||size|");
    if (json_object_get_int64(field(m, "containerID")) != 1000 ||
        json_object_get_int64(field(m, "hostID")) !=
            (i ? getgid() : getuid()) ||
        json_object_get_int64(field(m, "size")) != 1) {
      reject("id mapping");
    }
  }
  unsigned flags = 0U;
  json_object *ns = field(linux_cfg, "namespaces");
  if (!json_object_is_type(ns, json_type_array)) {
    reject("namespaces");
  }
  for (size_t i = 0; i < json_object_array_length(ns); i++) {
    json_object *n = json_object_array_get_idx(ns, i);
    keys(n, "|type|");
    unsigned f = (unsigned)namespace_flag(strfield(n, "type"));
    if ((flags & f) != 0U) {
      reject("duplicate namespace");
    }
    flags |= f;
  }
  if (flags !=
      (unsigned)(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS |
                 CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWCGROUP)) {
    reject("required namespaces");
  }
  const char *path_keys[] = {"maskedPaths", "readonlyPaths"};
  for (int i = 0; i < 2; i++) {
    char **paths = strings(field(linux_cfg, path_keys[i]));
    for (size_t j = 0; paths[j]; j++) {
      absolute(paths[j]);
    }
    free(paths);
  }
  json_object *mounts = field(cfg, "mounts");
  if (!json_object_is_type(mounts, json_type_array)) {
    reject("mounts");
  }
  if (json_object_array_length(mounts) < 8) {
    reject("required mount set");
  }
  json_object *work = json_object_array_get_idx(mounts, 5);
  const char *work_destination = strfield(work, "destination");
  absolute(work_destination);
  size_t work_length = strlen(work_destination);
  if (work_length < 2 || work_destination[work_length - 1] == '/' ||
      strstr(work_destination, "//") || strstr(work_destination, "/./") ||
      (work_length >= 2 && !strcmp(work_destination + work_length - 2, "/."))) {
    reject("project mount overlaps runtime mount or is not canonical");
  }
  if (staged_project) {
    if (!strcmp(work_destination, "/work")) {
      reject("staged project destination");
    }
    private_directory(strfield(work, "source"));
  } else if (strcmp(work_destination, "/work") &&
             strcmp(work_destination, strfield(work, "source"))) {
    reject("project mount must retain its host path");
  }
  const char *destinations[] = {"/proc",           "/dev",           "/dev/pts",
                                "/dev/shm",        work_destination, "/tmp",
                                "/opt/wineprefix", "/home/rebrew"};
  for (int j = 0; j < 8; j++) {
    if (j == 4) {
      continue;
    }
    size_t n = strlen(destinations[j]), d = strlen(work_destination);
    bool beneath = (bool)(!strncmp(work_destination, destinations[j], n) &&
                          work_destination[n] == '/');
    bool above = (bool)(!strncmp(destinations[j], work_destination, d) &&
                        (destinations[j][d] == '/' || !destinations[j][d]));
    if (above || (beneath && j != 5)) {
      reject("project mount overlaps runtime mount");
    }
  }
  const char *types[] = {"proc", "tmpfs", "devpts", "tmpfs",
                         "bind", "tmpfs", "bind",   "bind"};
  unsigned seen = 0;
  for (size_t i = 0; i < json_object_array_length(mounts); i++) {
    json_object *m = json_object_array_get_idx(mounts, i);
    keys(m, "|source||destination||type||options|");
    const char *destination = strfield(m, "destination");
    absolute(destination);
    const char *type = strfield(m, "type");
    int index = -1;
    for (int j = 0; j < 8; j++) {
      if (!strcmp(destination, destinations[j])) {
        index = j;
      }
    }
    if (index < 0) {
      if (strcmp(type, "bind")) {
        reject("extra mount must be a readonly bind");
      }
      for (int j = 0; j < 8; j++) {
        size_t n = strlen(destinations[j]), d = strlen(destination);
        if ((!strncmp(destination, destinations[j], n) &&
             (destination[n] == '/' || !destination[n])) ||
            (!strncmp(destinations[j], destination, d) &&
             (destinations[j][d] == '/' || !destinations[j][d]))) {
          reject("extra mount overlaps runtime mount");
        }
      }
      json_object *options = field(m, "options");
      bool readonly = false;
      for (size_t j = 0; j < json_object_array_length(options); j++) {
        if (!strcmp(string(json_object_array_get_idx(options, j)), "ro")) {
          readonly = true;
        }
      }
      if (!readonly) {
        reject("writable external include mount");
      }
    } else {
      if ((seen & (1U << (unsigned)index)) || strcmp(type, types[index])) {
        reject("runtime mount destination/type");
      }
      seen |= 1U << (unsigned)index;
    }
    if ((index == 2 || index == 3) && !(seen & 2U)) {
      reject("/dev mount must precede its children");
    }
    if (strcmp(type, "proc") && strcmp(type, "tmpfs") &&
        strcmp(type, "devpts") && strcmp(type, "bind")) {
      reject("mount type");
    }
    if (!strcmp(type, "bind")) {
      absolute(strfield(m, "source"));
    }
    json_object *opts = NULL;
    if (json_object_object_get_ex(m, "options", &opts)) {
      char **s = strings(opts);
      for (size_t j = 0; s[j]; j++) {
        bool flag =
            (bool)(!strcmp(s[j], "ro") || !strcmp(s[j], "rw") ||
                   !strcmp(s[j], "nosuid") || !strcmp(s[j], "nodev") ||
                   !strcmp(s[j], "noexec") || !strcmp(s[j], "strictatime"));
        bool bind = (bool)!strcmp(type, "bind");
        bool specific =
            (bool)(bind ? (!strcmp(s[j], "bind") || !strcmp(s[j], "rbind"))
                        : (!strncmp(s[j], "mode=", 5) ||
                           !strncmp(s[j], "size=", 5) ||
                           !strncmp(s[j], "ptmxmode=", 9) ||
                           !strcmp(s[j], "newinstance")));
        if (!flag && !specific) {
          reject("mount option");
        }
      }
      free(s);
    }
  }
  if (seen != 255U) {
    reject("missing runtime mount");
  }
  return cfg;
}
static json_object *load(const char *path, bool staged_project) {
  return validate_config(json_object_from_file(path), staged_project);
}
static json_object *load_fd(int fd, bool staged_project) {
  enum { CONFIG_MAX = 1024 * 1024 };
  char *buf = malloc((size_t)CONFIG_MAX + 1U);
  if (!buf) {
    fail("malloc");
  }
  size_t total = 0;
  for (;;) {
    ssize_t k = read(fd, buf + total, (size_t)CONFIG_MAX + 1U - total);
    if (k < 0 && errno == EINTR) {
      continue;
    }
    if (k < 0) {
      free(buf);
      fail("config read");
    }
    if (k == 0) {
      break;
    }
    total += (size_t)k;
    if (total > (size_t)CONFIG_MAX) {
      free(buf);
      reject("config size");
    }
  }
  buf[total] = '\0';
  json_object *cfg =
      memchr(buf, '\0', total) == NULL ? json_tokener_parse(buf) : NULL;
  free(buf);
  return validate_config(cfg, staged_project);
}
static const char *runtime_root;
static int target_fd(int rootfd, const char *path) {
  struct open_how how = {.flags = O_PATH | O_CLOEXEC,
                         .resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS};
  return (int)syscall(SYS_openat2, rootfd, path, &how, sizeof(how));
}
static void fd_path(char *out, size_t n, int fd) {
  if (snprintf(out, n, "/proc/self/fd/%d", fd) >= (int)n) {
    reject("fd path");
  }
}
static void do_mount(json_object *m, int rootfd) {
  const char *dest = strfield(m, "destination"), *type = strfield(m, "type"),
             *source = strfield(m, "source");
  int fd = target_fd(rootfd, dest);
  if (fd < 0 && errno == ENOENT) {
    char partial[PATH_MAX] = "", *copy = strdup(dest), *save = NULL;
    if (!copy) {
      fail("strdup");
    }
    for (char *part = strtok_r(copy, "/", &save); part;
         part = strtok_r(NULL, "/", &save)) {
      char parent[PATH_MAX];
      if (snprintf(parent, sizeof(parent), "%s", partial[0] ? partial : "/") >=
          (int)sizeof(parent)) {
        reject("mount target path");
      }
      if (strlen(partial) + strlen(part) + 2 >= sizeof(partial)) {
        reject("mount target size");
      }
      strcat(partial, "/");
      strcat(partial, part);
      int next = target_fd(rootfd, partial);
      if (next >= 0) {
        close(next);
        continue;
      }
      if (errno != ENOENT) {
        fail("mount target resolution");
      }
      int pfd = target_fd(rootfd, parent);
      if (pfd < 0) {
        fail("mount target parent");
      }
      if (mkdirat(pfd, part, 0755) && errno != EEXIST) {
        fail("mount target mkdir");
      }
      close(pfd);
    }
    free(copy);
    fd = target_fd(rootfd, dest);
  }
  if (fd < 0) {
    fail(dest);
  }
  char target[64];
  fd_path(target, sizeof(target), fd);
  unsigned long flags = 0;
  bool bind = false, recursive = false;
  char data[1024] = "";
  json_object *opts = NULL;
  if (json_object_object_get_ex(m, "options", &opts)) {
    for (size_t j = 0; j < json_object_array_length(opts); j++) {
      const char *o = string(json_object_array_get_idx(opts, j));
      if (!strcmp(o, "ro")) {
        flags |= MS_RDONLY;
      } else if (!strcmp(o, "rw")) {
        flags &= ~(unsigned long)MS_RDONLY;
      } else if (!strcmp(o, "nosuid")) {
        flags |= MS_NOSUID;
      } else if (!strcmp(o, "nodev")) {
        flags |= MS_NODEV;
      } else if (!strcmp(o, "noexec")) {
        flags |= MS_NOEXEC;
      } else if (!strcmp(o, "strictatime")) {
        flags |= MS_STRICTATIME;
      } else if (!strcmp(o, "bind")) {
        bind = true;
      } else if (!strcmp(o, "rbind")) {
        bind = true;
        recursive = true;
      } else if (!strncmp(o, "mode=", 5) || !strncmp(o, "size=", 5) ||
                 !strncmp(o, "ptmxmode=", 9) || !strcmp(o, "newinstance")) {
        if (strlen(data) + strlen(o) + 2 >= sizeof(data)) {
          reject("mount options size");
        }
        if (data[0]) {
          strcat(data, ",");
        }
        strcat(data, o);
      } else {
        reject("mount option");
      }
    }
  }
  if (!strcmp(type, "bind")) {
    bind = true;
  }
  if (bind) {
    if (!strcmp(dest, "/home/rebrew") || !strcmp(dest, "/opt/wineprefix")) {
      char expected[PATH_MAX];
      if (snprintf(expected, sizeof(expected), "%s%s", runtime_root, dest) >=
              (int)sizeof(expected) ||
          strcmp(source, expected)) {
        reject("runtime state bind source");
      }
      source = target;
    }
    if (mount(source, target, NULL, MS_BIND | (recursive ? MS_REC : 0), NULL)) {
      fail("bind mount");
    }
    close(fd);
    fd = target_fd(rootfd, dest);
    if (fd < 0) {
      fail("reopen bind mount");
    }
    fd_path(target, sizeof(target), fd);
    if (mount(NULL, target, NULL, MS_BIND | MS_REMOUNT | flags, NULL)) {
      fail("bind remount");
    }
  } else if (mount(source, target, type, flags, data[0] ? data : NULL)) {
    fail(dest);
  }
  close(fd);
}
static void default_devices(int rootfd) {
  int fd = target_fd(rootfd, "/dev");
  if (fd < 0) {
    fail("/dev");
  }
  const char *names[] = {"null", "zero", "full", "random", "urandom", "tty"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    int out = openat(fd, names[i], O_CREAT | O_WRONLY | O_CLOEXEC, 0666);
    if (out < 0) {
      fail("device placeholder");
    }
    close(out);
    char src[64], dst[96];
    if (snprintf(src, sizeof(src), "/dev/%s", names[i]) >= (int)sizeof(src) ||
        snprintf(dst, sizeof(dst), "/proc/self/fd/%d/%s", fd, names[i]) >=
            (int)sizeof(dst)) {
      fail("device path");
    }
    if (mount(src, dst, NULL, MS_BIND, NULL)) {
      fail("device bind");
    }
  }
  const char *names2[] = {"fd", "stdin", "stdout", "stderr", "ptmx"};
  const char *links[] = {"/proc/self/fd", "/proc/self/fd/0", "/proc/self/fd/1",
                         "/proc/self/fd/2", "pts/ptmx"};
  for (size_t i = 0; i < 5; i++) {
    if (symlinkat(links[i], fd, names2[i]) && errno != EEXIST) {
      fail("device symlink");
    }
  }
  close(fd);
}
static void paths(json_object *a, int rootfd, bool readonly) {
  for (size_t i = 0; i < json_object_array_length(a); i++) {
    const char *p = string(json_object_array_get_idx(a, i));
    int fd = target_fd(rootfd, p);
    if (fd < 0) {
      if (errno == ENOENT || errno == ENOTDIR) {
        continue;
      }
      fail(p);
    }
    struct stat st;
    if (fstat(fd, &st)) {
      fail("fstat");
    }
    char dst[64];
    fd_path(dst, sizeof(dst), fd);
    if (readonly) {
      if (mount(dst, dst, NULL, MS_BIND | MS_REC, NULL)) {
        fail("readonly bind");
      }
      close(fd);
      fd = target_fd(rootfd, p);
      if (fd < 0) {
        fail("reopen readonly path");
      }
      fd_path(dst, sizeof(dst), fd);
      if (mount(NULL, dst, NULL,
                MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV |
                    MS_NOEXEC,
                NULL)) {
        fail("readonly path");
      }
    } else if (S_ISDIR(st.st_mode)) {
      if (mount("tmpfs", dst, "tmpfs",
                MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                "size=4096,mode=000")) {
        fail("mask directory");
      }
    } else if (mount("/dev/null", dst, NULL, MS_BIND, NULL)) {
      fail("mask file");
    }
    close(fd);
  }
}
static void apply_process(json_object *cfg) {
  json_object *p = field(cfg, "process"), *limits = field(p, "rlimits");
  for (size_t i = 0; i < json_object_array_length(limits); i++) {
    json_object *r = json_object_array_get_idx(limits, i);
    struct rlimit l = {(rlim_t)json_object_get_int64(field(r, "soft")),
                       (rlim_t)json_object_get_int64(field(r, "hard"))};
    if (setrlimit(RLIMIT_NOFILE, &l)) {
      fail("setrlimit");
    }
  }
  if (chdir(strfield(p, "cwd"))) {
    fail("process cwd");
  }
  if (getuid() != 1000 || getgid() != 1000) {
    reject("effective user mapping");
  }
  for (int c = 0; c <= CAP_LAST_CAP; c++) {
    if (prctl(PR_CAPBSET_DROP, c, 0, 0, 0) && errno != EINVAL) {
      fail("drop capability bounding set");
    }
  }
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)) {
    fail("clear ambient capabilities");
  }
  struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3,
                                       .pid = 0};
  struct __user_cap_data_struct data[2] = {{0}, {0}};
  if (syscall(SYS_capset, &h, data)) {
    fail("capset");
  }
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) {
    fail("no_new_privs");
  }
}
static void exec_process(json_object *cfg) {
  char **argv = strings(field(field(cfg, "process"), "args")),
       **env = strings(field(field(cfg, "process"), "env"));
  if (!argv[0]) {
    reject("process args");
  }
  if (syscall(SYS_close_range, 3U, ~0U, 0)) {
    fail("close_range");
  }
  execve(argv[0], argv, env);
  fail("execve");
}
/* Serve request limit. Keep in sync with _SESSION_REQUEST_MAX in unshare.py. */
#define REQUEST_MAX ((size_t)128 * 1024)
/* Wire pins: the session channel speaks a 128 KiB request cap and a
 * little-endian int32 reply (see serve() and _SessionWorker in
 * unshare.py). A widened request buffer or reply type would silently
 * desync the peer, so refuse the build instead. */
_Static_assert(
    REQUEST_MAX == (size_t)128 * 1024, // NOLINT(misc-redundant-expression)
    "session REQUEST_MAX must stay 128 KiB (unshare.py _SESSION_REQUEST_MAX)");
_Static_assert(sizeof(int32_t) == 4, "session reply wire is int32");
static pid_t start(char **argv, char **env, const char *cwd, int devnull,
                   int out, int err) {
  if (!argv || !argv[0]) {
    dprintf(err, "rebrew-unshare: execve argv: Invalid argument\n");
    return -1;
  }
  posix_spawn_file_actions_t fa;
  if (posix_spawn_file_actions_init(&fa)) {
    fail("posix_spawn_file_actions_init");
  }
  int fa_rc = posix_spawn_file_actions_adddup2(&fa, devnull, 0);
  if (!fa_rc && out != 1) {
    fa_rc = posix_spawn_file_actions_adddup2(&fa, out, 1);
  }
  if (!fa_rc && err != 2) {
    fa_rc = posix_spawn_file_actions_adddup2(&fa, err, 2);
  }
  if (!fa_rc) {
    fa_rc = posix_spawn_file_actions_addchdir_np(&fa, cwd);
  }
  if (fa_rc) {
    posix_spawn_file_actions_destroy(&fa);
    errno = fa_rc;
    fail("posix_spawn_file_actions");
  }
  pid_t pid = -1;
  int rc = posix_spawn(&pid, argv[0], &fa, NULL, argv, env);
  posix_spawn_file_actions_destroy(&fa);
  if (rc != 0) {
    dprintf(err, "rebrew-unshare: spawn: %s\n", strerror(rc));
    return -1;
  }
  return pid;
}
static int finish(pid_t pid) {
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      fail("waitpid");
    }
  }
  /* Namespace init must reap reparented daemons. */
  while (waitpid(-1, NULL, WNOHANG) > 0) {
    ;
  }
  return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
/* Require exit 0 from the initial profile process. Serve until channel EOF.
 * Requests carry {"args": [...], "cwd": "/..."} and stdout/stderr descriptors.
 * Run in the profile environment and return int32 exit status (128 + signal
 * when killed). A malformed request ends the session with status 125. */
static void serve(json_object *cfg, int channel) {
  if (fcntl(channel, F_SETFD, FD_CLOEXEC) < 0) {
    fail("channel cloexec");
  }
  int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
  if (devnull < 0) {
    fail("/dev/null");
  }
  json_object *p = field(cfg, "process");
  char **env = strings(field(p, "env")), **session = strings(field(p, "args"));
  pid_t session_pid = start(session, env, strfield(p, "cwd"), devnull, 1, 2);
  int status = session_pid < 0 ? 125 : finish(session_pid);
  if (status) {
    if (fprintf(stderr, "rebrew-unshare: session start exited with status %d\n",
                status) < 0) {
      _exit(125);
    }
    exit(125);
  }
  free(session);
  static char request[REQUEST_MAX + 1];
  for (;;) {
    union {
      struct cmsghdr header;
      char space[CMSG_SPACE(2 * sizeof(int))];
    } control;
    struct iovec iov = {request, REQUEST_MAX};
    struct msghdr msg = {.msg_iov = &iov,
                         .msg_iovlen = 1,
                         .msg_control = control.space,
                         .msg_controllen = sizeof(control.space)};
    ssize_t n = recvmsg(channel, &msg, MSG_CMSG_CLOEXEC);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0) {
      fail("session recvmsg");
    }
    if (n == 0) {
      exit(0);
    }
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (((unsigned)msg.msg_flags & (unsigned)(MSG_TRUNC | MSG_CTRUNC)) != 0U ||
        !c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
        c->cmsg_len != CMSG_LEN(2 * sizeof(int))) {
      reject("session request");
    }
    int fds[2];
    memcpy(fds, CMSG_DATA(c), sizeof(fds));
    request[n] = 0;
    json_object *r = memchr(request, '\0', (size_t)n) == NULL
                         ? json_tokener_parse(request)
                         : NULL;
    if (!r) {
      reject("session request");
    }
    keys(r, "|args||cwd|");
    char **argv = strings(field(r, "args"));
    if (!argv[0]) {
      reject("empty argv");
    }
    absolute(argv[0]);
    const char *cwd = strfield(r, "cwd");
    absolute(cwd);
    pid_t pid = start(argv, env, cwd, devnull, fds[0], fds[1]);
    close(fds[0]);
    close(fds[1]);
    int32_t result = pid < 0 ? 125 : finish(pid);
    free(argv);
    json_object_put(r);
    /* Wire format (``_SessionWorker.run`` in unshare.py): one little-endian
     * int32, stated here rather than the host's native byte order. */
    int32_t wire = (int32_t)htole32((uint32_t)result);
    if (send(channel, &wire, sizeof(wire), MSG_NOSIGNAL) !=
        (ssize_t)sizeof(wire)) {
      fail("session reply");
    }
  }
}
struct child_context {
  json_object *cfg;
  const char *rootfs, *lower, *overlay_work;
  int go_read, go_write, ready_read, ready_write, parentfd, channel;
};
/* The context crosses the clone() boundary as one opaque pointer; a
 * field added without updating the initializer in run() would read
 * uninitialized memory in the child. Pin the field count so the
 * initializer must grow with the struct. */
_Static_assert(sizeof(struct child_context) == sizeof(json_object *) +
                                                   3 * sizeof(const char *) +
                                                   6 * sizeof(int),
               "child_context size changed; update its initializer in run()");
static int init_child(void *opaque) {
  struct child_context *c = opaque;
  if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)) {
    fail("parent death signal");
  }
  struct pollfd pp = {.fd = c->parentfd, .events = POLLIN};
  if (poll(&pp, 1, 0) > 0) {
    _exit(125);
  }
  close(c->go_write);
  close(c->ready_read);
  char go = 0;
  if (read(c->go_read, &go, 1) != 1) {
    _exit(125);
  }
  close(c->go_read);
  close(c->parentfd);
  if (unshare(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS |
              CLONE_NEWCGROUP)) {
    fail("unshare");
  }
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
    fail("private mounts");
  }
  if (sethostname(strfield(c->cfg, "hostname"),
                  strlen(strfield(c->cfg, "hostname")))) {
    fail("hostname");
  }
  /* Keep disposable overlay state in a private bounded tmpfs: teardown frees
   * it in-kernel with no host disk I/O or mode-000 rmtree walk, and rootless
   * overlayfs works even when the host cache directory sits on overlayfs. */
  /* Wine can copy more than 512 MiB into a fresh prefix before linking. */
  bool wine_prefix = false, other_runner = false;
  json_object *env = field(field(c->cfg, "process"), "env");
  for (size_t i = 0; i < json_object_array_length(env); i++) {
    const char *entry = string(json_object_array_get_idx(env, i));
    if (strcmp(entry, "WINEPREFIX=/opt/wineprefix") == 0) {
      wine_prefix = true;
    }
    if (strncmp(entry, "REBREW_RUNNER=", 14) == 0 &&
        strcmp(entry, "REBREW_RUNNER=wine") != 0) {
      other_runner = true;
    }
  }
  const char *overlay_options =
      wine_prefix && !other_runner ? "size=2g,mode=700" : "size=512m,mode=700";
  if (mount("tmpfs", c->overlay_work, "tmpfs", MS_NOSUID | MS_NODEV,
            overlay_options)) {
    fail("overlay tmpfs mount");
  }
  char tmp_upper[PATH_MAX], tmp_work[PATH_MAX];
  if (snprintf(tmp_upper, sizeof(tmp_upper), "%s/u", c->overlay_work) >=
          (int)sizeof(tmp_upper) ||
      snprintf(tmp_work, sizeof(tmp_work), "%s/w", c->overlay_work) >=
          (int)sizeof(tmp_work)) {
    reject("overlay tmpfs path size");
  }
  if (mkdir(tmp_upper, 0700) || mkdir(tmp_work, 0700)) {
    fail("overlay tmpfs mkdir");
  }
  if (mkdir(c->rootfs, 0700) && errno != EEXIST) {
    fail("rootfs mkdir");
  }
  char overlay[PATH_MAX * 3 + 128];
  if (snprintf(overlay, sizeof(overlay),
               "lowerdir=%s,upperdir=%s,workdir=%s,userxattr,index=off,xino="
               "off,volatile",
               c->lower, tmp_upper, tmp_work) >= (int)sizeof(overlay)) {
    reject("overlay paths size");
  }
  if (mount("overlay", c->rootfs, "overlay", MS_NODEV | MS_NOSUID, overlay)) {
    fail("rootless overlay mount (requires user-namespace overlayfs)");
  }
  runtime_root = c->rootfs;
  int rootfd = open(c->rootfs, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (rootfd < 0) {
    fail("rootfs open");
  }
  json_object *mounts = field(c->cfg, "mounts");
  for (size_t i = 0; i < json_object_array_length(mounts); i++) {
    do_mount(json_object_array_get_idx(mounts, i), rootfd);
  }
  default_devices(rootfd);
  json_object *l = field(c->cfg, "linux");
  paths(field(l, "maskedPaths"), rootfd, false);
  paths(field(l, "readonlyPaths"), rootfd, true);
  if (mount(NULL, c->rootfs, NULL,
            MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL)) {
    fail("readonly rootfs");
  }
  if (fchdir(rootfd) || syscall(SYS_pivot_root, ".", ".") ||
      umount2(".", MNT_DETACH) || chdir("/")) {
    fail("pivot_root");
  }
  close(rootfd);
  apply_process(c->cfg);
  write_all(c->ready_write, "R", 1);
  close(c->ready_write);
  if (c->channel >= 0) {
    serve(c->cfg, c->channel);
  }
  exec_process(c->cfg);
  return 125;
}
/* Kill namespace init on peer closure. A parent death signal can fire
 * when the calling thread exits mid-session. */
static int wait_serving(pid_t pid, int channel) {
  int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
  if (pidfd < 0) {
    fail("pidfd_open");
  }
  struct pollfd fds[2] = {{.fd = pidfd, .events = POLLIN},
                          {.fd = channel, .events = 0}};
  for (;;) {
    if (poll(fds, 2, -1) < 0) {
      if (errno == EINTR) {
        continue;
      }
      fail("poll");
    }
    if (fds[0].revents) {
      break;
    }
    if (((unsigned)fds[1].revents & (unsigned)(POLLHUP | POLLERR)) != 0U) {
      kill(pid, SIGKILL);
      break;
    }
  }
  close(pidfd);
  return wait_child(pid);
}
static int run(json_object *cfg, const char *config_path, const char *stage_dir,
               int channel) {
  char cfg_real[PATH_MAX], lower[PATH_MAX], rootfs[PATH_MAX],
      overlay_work[PATH_MAX], candidate[PATH_MAX];
  const char *root = strfield(field(cfg, "root"), "path");
  if (stage_dir) {
    if (!realpath(stage_dir, overlay_work)) {
      fail("stage directory");
    }
    if (snprintf(rootfs, sizeof(rootfs), "%s/r", overlay_work) >=
        (int)sizeof(rootfs)) {
      reject("stage rootfs path size");
    }
    if (root[0] != '/') {
      reject("root path must be absolute with --stage");
    }
    if (!realpath(root, lower)) {
      fail("rootfs path");
    }
  } else {
    if (!realpath(config_path, cfg_real)) {
      fail("config path");
    }
    char *slash = strrchr(cfg_real, '/');
    *slash = 0;
    if (root[0] == '/') {
      if (snprintf(candidate, sizeof(candidate), "%s", root) >=
          (int)sizeof(candidate)) {
        reject("root path size");
      }
    } else if (snprintf(candidate, sizeof(candidate), "%s/%s", cfg_real,
                        root) >= (int)sizeof(candidate)) {
      reject("root path size");
    }
    if (!realpath(candidate, lower)) {
      fail("rootfs path");
    }
    const char *names[] = {"rootfs", "overlay-work"};
    char *paths_out[] = {rootfs, overlay_work};
    for (int i = 0; i < 2; i++) {
      if (snprintf(candidate, sizeof(candidate), "%s/%s", cfg_real, names[i]) >=
              (int)sizeof(candidate) ||
          !realpath(candidate, paths_out[i])) {
        fail("runtime directory");
      }
    }
  }
  const char *values[] = {lower, rootfs, overlay_work};
  for (int i = 0; i < 3; i++) {
    if (strchr(values[i], ',') || strchr(values[i], ':') ||
        strchr(values[i], '\\') || strchr(values[i], '\n') ||
        strchr(values[i], '\r')) {
      reject("overlay path contains unsupported separator");
    }
  }
  int go[2], ready[2];
  if (pipe2(go, O_CLOEXEC) || pipe2(ready, O_CLOEXEC)) {
    fail("pipe2");
  }
  int parentfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
  if (parentfd < 0) {
    fail("pidfd_open");
  }
  struct child_context context = {cfg,      rootfs, lower,    overlay_work,
                                  go[0],    go[1],  ready[0], ready[1],
                                  parentfd, channel};
  enum { STACK_BYTES = 1024 * 1024 };
  void *stack = malloc(STACK_BYTES);
  if (!stack) {
    fail("stack allocation");
  }
  child_pid = clone(init_child, (char *)stack + STACK_BYTES,
                    CLONE_NEWUSER | CLONE_NEWPID | SIGCHLD, &context);
  if (child_pid < 0) {
    fail("clone user/pid");
  }
  close(go[0]);
  close(ready[1]);
  close(parentfd);
  if (signal(SIGTERM, stop_child) == SIG_ERR ||
      signal(SIGINT, stop_child) == SIG_ERR ||
      signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
    fail("signal handler");
  }
  const char *maps[] = {"uid_map", "gid_map"};
  char path[128], value[128];
  if (snprintf(path, sizeof(path), "/proc/%d/setgroups", child_pid) >=
      (int)sizeof(path)) {
    fail("setgroups path");
  }
  write_file(path, "deny");
  for (int i = 0; i < 2; i++) {
    if (snprintf(path, sizeof(path), "/proc/%d/%s", child_pid, maps[i]) >=
            (int)sizeof(path) ||
        snprintf(value, sizeof(value), "1000 %u 1\n",
                 i ? getgid() : getuid()) >= (int)sizeof(value)) {
      fail("id map path");
    }
    write_file(path, value);
  }
  write_all(go[1], "G", 1);
  close(go[1]);
  char byte = 0;
  ssize_t n = read(ready[0], &byte, 1);
  close(ready[0]);
  (void)n;
  (void)byte;
  int result =
      channel >= 0 ? wait_serving(child_pid, channel) : wait_child(child_pid);
  free(stack);
  return result;
}
static int parse_fd_arg(const char *arg, const char *label) {
  char *end = NULL;
  errno = 0;
  long fd = strtol(arg, &end, 10);
  if (errno || end == arg || *end || fd < 3 || fd > INT_MAX) {
    reject(label);
  }
  return (int)fd;
}
int main(int argc, char **argv) {
  int channel = -1;
  int config_fd = -1;
  const char *stage_dir = NULL;
  const char *config_path = NULL;
  bool staged_project = false;
  int i = 1;
  while (i < argc) {
    if (!strcmp(argv[i], "--serve") && i + 1 < argc && channel < 0) {
      int fd = parse_fd_arg(argv[i + 1], "serve channel");
      struct stat st;
      if (fstat(fd, &st) || !S_ISSOCK(st.st_mode)) {
        reject("serve channel");
      }
      channel = fd;
      i += 2;
    } else if (!strcmp(argv[i], "--config-fd") && i + 1 < argc &&
               config_fd < 0) {
      int fd = parse_fd_arg(argv[i + 1], "config fd");
      struct stat st;
      if (fstat(fd, &st) || (!S_ISREG(st.st_mode) && !S_ISFIFO(st.st_mode))) {
        reject("config fd");
      }
      config_fd = fd;
      i += 2;
    } else if (!strcmp(argv[i], "--stage") && i + 1 < argc && !stage_dir) {
      stage_dir = argv[i + 1];
      i += 2;
    } else if (!strcmp(argv[i], "--staged-project") && !staged_project) {
      staged_project = true;
      i += 1;
    } else if (i == argc - 1 && config_fd < 0 && !stage_dir) {
      config_path = argv[i];
      i += 1;
    } else {
      if (fprintf(stderr,
                  "usage: rebrew-unshare [--serve FD | --staged-project] "
                  "(CONFIG | --config-fd FD --stage DIR)\n") < 0) {
        _exit(125);
      }
      return 125;
    }
  }
  if ((config_fd >= 0) != (stage_dir != NULL) ||
      (config_fd < 0 && !config_path) || (staged_project && channel >= 0)) {
    if (fprintf(stderr, "usage: rebrew-unshare [--serve FD | --staged-project] "
                        "(CONFIG | --config-fd FD --stage DIR)\n") < 0) {
      _exit(125);
    }
    return 125;
  }
  if (channel < 0) {
    /* A killed caller must not leave this supervisor or its PID namespace
     * alive. */
    pid_t parent = getppid();
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)) {
      fail("supervisor parent death signal");
    }
    if (parent == 1 || getppid() != parent) {
      return 125;
    }
  }
  json_object *cfg = NULL;
  if (config_fd >= 0) {
    cfg = load_fd(config_fd, staged_project);
    close(config_fd);
  } else {
    cfg = load(config_path, staged_project);
  }
  return run(cfg, config_path, stage_dir, channel);
}
