
void FUN_1400bdd00(longlong *param_1,int param_2,longlong param_3)

{
  longlong *plVar1;
  longlong *plVar2;
  longlong *plVar3;
  undefined4 uVar4;
  
  if (*(short *)(param_3 + 0x34) < 0) {
    plVar1 = (longlong *)FUN_140011980();
    uVar4 = 0xa13;
  }
  else {
    plVar1 = (longlong *)FUN_140011980();
    uVar4 = 0x613;
  }
  plVar3 = (longlong *)param_1[2];
  if (plVar3 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar3 = FUN_1400119b0(param_1);
  }
  if (param_2 == 2) {
    plVar2 = (longlong *)param_1[0x14];
    if ((longlong *)param_1[0x14] == (longlong *)0x0) {
      plVar2 = param_1;
    }
    *(undefined1 *)((longlong)plVar2 + 0x21) = 1;
  }
  FUN_140073cc0(plVar3,0x45,uVar4,param_2,0,plVar1,0xfffffff9);
  if (0 < (longlong)(int)plVar3[0x13]) {
    *(undefined2 *)(plVar3[0x12] + -0x16 + (longlong)(int)plVar3[0x13] * 0x18) = 2;
  }
  return;
}

