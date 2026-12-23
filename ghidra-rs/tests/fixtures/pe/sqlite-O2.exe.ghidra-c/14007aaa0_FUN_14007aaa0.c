
void FUN_14007aaa0(longlong *param_1,undefined4 param_2,int param_3,longlong *param_4,char param_5,
                  byte param_6)

{
  longlong *plVar1;
  longlong *plVar2;
  
  plVar1 = (longlong *)param_1[2];
  if (plVar1 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar1 = FUN_1400119b0(param_1);
  }
  if (param_3 == 2) {
    plVar2 = (longlong *)param_1[0x14];
    if ((longlong *)param_1[0x14] == (longlong *)0x0) {
      plVar2 = param_1;
    }
    *(undefined1 *)((longlong)plVar2 + 0x21) = 1;
  }
  FUN_140073cc0(plVar1,0x45,param_2,param_3,0,param_4,(int)param_5);
  if (0 < (longlong)(int)plVar1[0x13]) {
    *(ushort *)(plVar1[0x12] + -0x16 + (longlong)(int)plVar1[0x13] * 0x18) = (ushort)param_6;
  }
  return;
}

