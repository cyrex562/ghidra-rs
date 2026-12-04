
void FUN_1400065c0(ulonglong *param_1,undefined8 *param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  
  if (0xfffffffffffffff6 < param_4) {
                    /* WARNING: Subroutine does not return */
    FUN_140007db0(param_1,param_2,param_3,param_4);
  }
  if (param_4 < 0x17) {
    *(char *)param_1 = (char)param_4 * '\x02';
    puVar2 = (undefined8 *)((longlong)param_1 + 1);
    *(char *)param_1 = (char)param_3 * '\x02';
  }
  else {
    uVar1 = (param_4 & 0xfffffffffffffff8) + 8;
    uVar3 = 0x1a;
    if (uVar1 != 0x18) {
      uVar3 = uVar1;
    }
    puVar2 = (undefined8 *)FUN_140004c30(uVar3,param_2,param_3,param_4);
    *param_1 = uVar3 | 1;
    param_1[1] = param_4;
    param_1[2] = (ulonglong)puVar2;
    param_1[1] = param_3;
  }
  FUN_14000ff70(puVar2,param_2,param_3);
  *(undefined1 *)((longlong)puVar2 + param_3) = 0;
  return;
}

