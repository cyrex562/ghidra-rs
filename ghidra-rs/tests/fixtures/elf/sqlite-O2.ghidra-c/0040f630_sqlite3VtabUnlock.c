
void sqlite3VtabUnlock(undefined8 *param_1)

{
  int *piVar1;
  undefined8 uVar2;
  long lVar3;
  long *plVar4;
  
  piVar1 = (int *)(param_1 + 3);
  *piVar1 = *piVar1 + -1;
  uVar2 = *param_1;
  if (*piVar1 != 0) {
    return;
  }
  lVar3 = param_1[1];
  plVar4 = (long *)param_1[2];
  piVar1 = (int *)(lVar3 + 0x10);
  *piVar1 = *piVar1 + -1;
  if (*piVar1 == 0) {
    if (*(code **)(lVar3 + 0x20) != (code *)0x0) {
      (**(code **)(lVar3 + 0x20))(*(undefined8 *)(lVar3 + 0x18));
    }
    sqlite3DbFreeNN(uVar2,lVar3);
  }
  if (plVar4 != (long *)0x0) {
    (**(code **)(*plVar4 + 0x20))(plVar4);
  }
  sqlite3DbFreeNN(uVar2,param_1);
  return;
}

