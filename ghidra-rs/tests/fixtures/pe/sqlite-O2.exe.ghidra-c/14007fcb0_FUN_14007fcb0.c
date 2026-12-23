
void FUN_14007fcb0(longlong *param_1,longlong param_2,int param_3)

{
  undefined8 *puVar1;
  longlong lVar2;
  
  lVar2 = 10 - (longlong)*(int *)((longlong)param_1 + 0x44);
  puVar1 = FUN_140032fe0(*param_1,(undefined8 *)param_1[10],lVar2 * 4);
  param_1[10] = (longlong)puVar1;
  if (puVar1 == (undefined8 *)0x0) {
    *(undefined4 *)(param_1 + 9) = 0;
  }
  else {
    *(int *)(param_1 + 9) = (int)lVar2;
    *(undefined4 *)((longlong)puVar1 + (longlong)param_3 * 4) = *(undefined4 *)(param_2 + 0x98);
  }
  return;
}

