
void FUN_1400c7d00(undefined8 *param_1)

{
  longlong *plVar1;
  undefined8 *puVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    puVar2 = (undefined8 *)FUN_14000e330((longlong)param_1,0);
  }
  else {
    puVar2 = *(undefined8 **)(param_1[2] + 0x10);
  }
  if (puVar2 == (undefined8 *)0x0) {
    uVar3 = 0;
    uVar4 = 0;
  }
  else {
    uVar3 = (undefined4)*puVar2;
    uVar4 = (undefined4)((ulonglong)*puVar2 >> 0x20);
  }
  plVar1 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar1 + 9) & 0x24) == 0) {
    *(undefined2 *)(plVar1 + 1) = 1;
    if (NAN((double)CONCAT44(uVar4,uVar3)) || NAN((double)CONCAT44(uVar4,uVar3))) {
      return;
    }
  }
  else {
    FUN_140032c20(plVar1);
    if (NAN((double)CONCAT44(uVar4,uVar3)) || NAN((double)CONCAT44(uVar4,uVar3))) {
      return;
    }
  }
  *plVar1 = CONCAT44(uVar4,uVar3);
  *(undefined2 *)(plVar1 + 1) = 8;
  return;
}

