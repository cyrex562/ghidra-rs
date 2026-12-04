
void FUN_14003d4f0(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *_Memory;
  undefined8 uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  
  puVar4 = (undefined8 *)param_1[1];
  if (puVar4 == (undefined8 *)param_1[2]) {
    _Memory = (undefined8 *)*param_1;
    uVar3 = (longlong)puVar4 - (longlong)_Memory;
    if (_Memory == param_1 + 3) {
      puVar2 = malloc(uVar3 * 2);
      if (puVar2 == (undefined8 *)0x0) goto LAB_14003d58d;
      FUN_14000ff70(puVar2,_Memory,uVar3);
      *param_1 = puVar2;
    }
    else {
      puVar2 = realloc(_Memory,uVar3 * 2);
      *param_1 = puVar2;
      if (puVar2 == (undefined8 *)0x0) {
LAB_14003d58d:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
    puVar4 = (undefined8 *)((longlong)puVar2 + uVar3);
    param_1[2] = puVar2 + ((longlong)uVar3 >> 2);
  }
  uVar1 = *param_2;
  param_1[1] = puVar4 + 1;
  *puVar4 = uVar1;
  return;
}

