
void FUN_140009140(ulonglong *param_1,undefined8 *param_2,ulonglong param_3,undefined8 param_4)

{
  ulonglong uVar1;
  ulonglong uVar2;
  undefined8 *puVar3;
  
  if (0xfffffffffffffff6 < param_3) {
                    /* WARNING: Subroutine does not return */
    FUN_14000a7c0(param_1,param_2,param_3,param_4);
  }
  if (param_3 < 0x17) {
    *(char *)param_1 = (char)param_3 * '\x02';
    puVar3 = (undefined8 *)((longlong)param_1 + 1);
  }
  else {
    uVar1 = (param_3 & 0xfffffffffffffff8) + 8;
    uVar2 = 0x1a;
    if (uVar1 != 0x18) {
      uVar2 = uVar1;
    }
    puVar3 = (undefined8 *)FUN_140007640(uVar2,param_2,param_3,param_4);
    *param_1 = uVar2 | 1;
    param_1[1] = param_3;
    param_1[2] = (ulonglong)puVar3;
  }
  FUN_140012980(puVar3,param_2,param_3);
  *(undefined1 *)((longlong)puVar3 + param_3) = 0;
  return;
}

