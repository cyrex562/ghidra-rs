
void FUN_1400bf9a0(longlong *param_1,longlong param_2)

{
  undefined8 *puVar1;
  int iVar2;
  longlong lVar3;
  longlong *plVar4;
  
  plVar4 = FUN_14001cfd0(*param_1,8);
  if (plVar4 != (longlong *)0x0) {
    *plVar4 = param_2;
  }
  FUN_140073cc0(param_1,0x47,0,1,0,plVar4,0xfffffff2);
  iVar2 = (int)param_1[0x13];
  if (iVar2 < *(int *)((longlong)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar2 + 1;
    lVar3 = param_1[0x12];
    puVar1 = (undefined8 *)(lVar3 + (longlong)iVar2 * 0x18);
    *puVar1 = 0x100000052;
    puVar1[1] = 1;
    *(undefined8 *)(lVar3 + 0x10 + (longlong)iVar2 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)param_1,0x52,1,1,0);
  }
  return;
}

