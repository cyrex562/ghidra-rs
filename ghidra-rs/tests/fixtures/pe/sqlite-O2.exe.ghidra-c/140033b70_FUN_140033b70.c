
undefined8 FUN_140033b70(longlong *param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = FUN_140032d90(param_1,*(int *)((longlong)param_1 + 0xc) + 3,1);
  uVar2 = 7;
  if ((int)uVar1 == 0) {
    *(undefined1 *)(param_1[2] + (longlong)*(int *)((longlong)param_1 + 0xc)) = 0;
    *(undefined1 *)(param_1[2] + 1 + (longlong)*(int *)((longlong)param_1 + 0xc)) = 0;
    *(undefined1 *)(param_1[2] + 2 + (longlong)*(int *)((longlong)param_1 + 0xc)) = 0;
    *(byte *)((longlong)param_1 + 9) = *(byte *)((longlong)param_1 + 9) | 2;
    uVar2 = 0;
  }
  return uVar2;
}

