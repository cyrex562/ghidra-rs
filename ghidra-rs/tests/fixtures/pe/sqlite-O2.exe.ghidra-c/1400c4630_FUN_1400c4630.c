
void FUN_1400c4630(undefined8 *param_1,longlong *param_2)

{
  byte bVar1;
  uint uVar2;
  char *pcVar3;
  
  bVar1 = *(byte *)((longlong)param_2 + 0x1c);
  if (bVar1 == 0) {
    if ((*(byte *)((longlong)param_2 + 0x1d) & 4) != 0) {
      FUN_14000d700(param_1,(undefined8 *)param_2[1],(int)param_2[3],'\x01',FUN_14000e210);
      return;
    }
    FUN_14000d700(param_1,(undefined8 *)&DAT_1400fd294,0,'\x01',(undefined *)0x0);
  }
  else {
    uVar2 = (uint)bVar1;
    *(uint *)((longlong)param_1 + 0x24) = uVar2;
    if ((*(byte *)((longlong *)*param_1 + 1) & 1) != 0) {
      if (uVar2 == 100) {
        pcVar3 = "another row available";
      }
      else if (uVar2 == 0x65) {
        pcVar3 = "no more rows available";
      }
      else {
        pcVar3 = "unknown error";
        if ((bVar1 < 0x1d) && ((0x1410004UL >> ((ulonglong)bVar1 & 0x3f) & 1) == 0)) {
          pcVar3 = (&PTR_s_not_an_error_1401084f0)[uVar2];
        }
      }
      FUN_14000d980((longlong *)*param_1,(undefined8 *)pcVar3,-1,'\x01',(undefined *)0x0);
    }
  }
  FUN_140005c40(param_2);
  return;
}

