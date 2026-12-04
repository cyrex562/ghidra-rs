
void FUN_1400091d0(ulonglong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  undefined1 (*pauVar2) [16];
  ulonglong uVar3;
  
  if (0xfffffffffffffff6 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_14000a7c0(param_1,param_2,param_3,param_4);
  }
  if (param_2 < 0x17) {
    *(char *)param_1 = (char)param_2 * '\x02';
    pauVar2 = (undefined1 (*) [16])((longlong)param_1 + 1);
    if (param_2 == 0) goto LAB_140009244;
  }
  else {
    uVar1 = (param_2 & 0xfffffffffffffff8) + 8;
    uVar3 = 0x1a;
    if (uVar1 != 0x18) {
      uVar3 = uVar1;
    }
    pauVar2 = (undefined1 (*) [16])FUN_140007640(uVar3,param_2,param_3,param_4);
    *param_1 = uVar3 | 1;
    param_1[1] = param_2;
    param_1[2] = (ulonglong)pauVar2;
  }
  FUN_140011c90(pauVar2,(uint)param_3,param_2);
LAB_140009244:
  (*pauVar2)[param_2] = 0;
  return;
}

