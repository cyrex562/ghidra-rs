
undefined8 * FUN_14009a930(ulonglong *param_1,longlong param_2,int param_3)

{
  undefined8 *puVar1;
  
  if ((*(longlong *)(param_2 + 0x50) != 0) &&
     (puVar1 = FUN_14009a930(param_1,*(longlong *)(param_2 + 0x50),param_3),
     puVar1 != (undefined8 *)0x0)) {
    return puVar1;
  }
  if (param_3 < **(int **)(param_2 + 0x20)) {
    puVar1 = FUN_140055ee0(param_1,*(byte **)(*(int **)(param_2 + 0x20) + (longlong)param_3 * 8 + 2)
                          );
    return puVar1;
  }
  return (undefined8 *)0x0;
}

