{ ADDRESS: MAIN 0x1000 }
unit U;
interface
procedure Run; forward;
implementation
const S = '{ ADDRESS: WRONG 0x9999 }';
{ disabled (* ADDRESS: WRONG 0x8888 *) }
procedure Later; forward;
{ ADDRESS: MAIN 0x2000 }
procedure Run; far;
begin end;
(* ADDRESS: MAIN 0x3000 *)
procedure TForm.Click(Sender: TObject);
begin end;
end.
