
void FUN_140077a10(longlong *param_1,byte *param_2,int param_3,undefined4 param_4)

{
  uint uVar1;
  longlong *plVar2;
  undefined8 local_30;
  
  if (param_2 != (byte *)0x0) {
    uVar1 = FUN_1400d1d60((longlong)param_2);
    FUN_140033c30(param_2,(double *)&local_30,uVar1 & 0x3fffffff,1);
    if (param_3 != 0) {
      local_30._7_1_ = local_30._7_1_ ^ 0x80;
    }
    plVar2 = FUN_14001cfd0(*param_1,8);
    if (plVar2 != (longlong *)0x0) {
      *plVar2 = CONCAT17(local_30._7_1_,(undefined7)local_30);
    }
    FUN_140073cc0(param_1,0x98,0,param_4,0,plVar2,0xfffffff3);
  }
  return;
}

