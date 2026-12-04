
void FUN_140009080(ulonglong *param_1,undefined8 *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  
  if (0x7ffffffffffffff5 < param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_14000cec0(param_1,param_2,param_3,param_4);
  }
  if (param_4 < 0xb) {
    *(char *)param_1 = (char)param_4 * '\x02';
    puVar2 = (undefined8 *)((longlong)param_1 + 2);
    *(char *)param_1 = (char)param_3 * '\x02';
  }
  else {
    uVar1 = (param_4 & 0x7ffffffffffffffc) + 4;
    uVar3 = 0xe;
    if (uVar1 != 0xc) {
      uVar3 = uVar1;
    }
    puVar2 = (undefined8 *)FUN_140007640(uVar3 * 2,param_2,param_3,param_4);
    *param_1 = uVar3 | 1;
    param_1[1] = param_4;
    param_1[2] = (ulonglong)puVar2;
    param_1[1] = param_3;
  }
  FUN_140012980(puVar2,param_2,param_3 * 2);
  *(undefined2 *)((longlong)puVar2 + param_3 * 2) = 0;
  return;
}

