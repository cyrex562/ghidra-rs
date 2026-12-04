
ulonglong *
FUN_140006aa0(ulonglong *param_1,ulonglong param_2,undefined8 param_3,undefined8 param_4)

{
  undefined1 (*pauVar1) [16];
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar2 = *param_1;
  uVar3 = (uVar2 & 0xfffffffffffffffe) - 1;
  uVar4 = 0x16;
  if ((*param_1 & 1) != 0) {
    uVar4 = uVar3;
  }
  if (uVar4 < param_2) {
    if (0xfffffffffffffff6 < param_2) {
                    /* WARNING: Subroutine does not return */
      FUN_140007db0(uVar3,uVar4,param_3,param_4);
    }
    if ((uVar2 & 1) == 0) {
      uVar3 = 0x16;
    }
    uVar2 = uVar3 * 2;
    if (uVar3 * 2 < param_2) {
      uVar2 = param_2;
    }
    uVar4 = 0xfffffffffffffff8;
    if (uVar3 < 0x7ffffffffffffff4) {
      uVar4 = (uVar2 & 0xfffffffffffffff8) + 8;
    }
    uVar2 = 0x1a;
    if (uVar4 != 0x18) {
      uVar2 = uVar4;
    }
    pauVar1 = (undefined1 (*) [16])FUN_140004c30(uVar2,0x7ffffffffffffff3,param_3,param_4);
    if ((*param_1 & 1) != 0) {
      FUN_140004d10((void *)param_1[2]);
    }
    *param_1 = uVar2 | 1;
    param_1[2] = (ulonglong)pauVar1;
    param_1[1] = 0;
  }
  else {
    if ((uVar2 & 1) == 0) {
      pauVar1 = (undefined1 (*) [16])((longlong)param_1 + 1);
    }
    else {
      pauVar1 = (undefined1 (*) [16])param_1[2];
    }
    if (param_2 == 0) goto LAB_140006b7d;
  }
  FUN_14000f280(pauVar1,(uint)param_3,param_2);
  uVar2 = (ulonglong)(byte)*param_1;
LAB_140006b7d:
  if ((uVar2 & 1) == 0) {
    *(char *)param_1 = (char)param_2 * '\x02';
  }
  else {
    param_1[1] = param_2;
  }
  (*pauVar1)[param_2] = 0;
  return param_1;
}

