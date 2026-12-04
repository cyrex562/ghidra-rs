
ulonglong *
FUN_140008730(ulonglong *param_1,undefined8 *param_2,ulonglong param_3,undefined8 param_4)

{
  void *pvVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar5 = *param_1;
  uVar2 = (uVar5 & 0xfffffffffffffffe) - 1;
  uVar6 = 0x16;
  if ((*param_1 & 1) != 0) {
    uVar6 = uVar2;
  }
  if (uVar6 < param_3) {
    if (0xfffffffffffffff6 < param_3) {
                    /* WARNING: Subroutine does not return */
      FUN_140007db0(uVar5,param_2,uVar6,param_4);
    }
    if ((uVar5 & 1) == 0) {
      uVar2 = 0x16;
    }
    uVar5 = uVar2 * 2;
    if (uVar2 * 2 < param_3) {
      uVar5 = param_3;
    }
    uVar3 = 0xfffffffffffffff8;
    if (uVar2 < 0x7ffffffffffffff4) {
      uVar3 = (uVar5 & 0xfffffffffffffff8) + 8;
    }
    uVar5 = 0x1a;
    if (uVar3 != 0x18) {
      uVar5 = uVar3;
    }
    puVar4 = (undefined8 *)FUN_140004c30(uVar5,0x7ffffffffffffff3,uVar6,param_4);
    uVar6 = *param_1;
    pvVar1 = (void *)param_1[2];
    FUN_140010230(puVar4,param_2,param_3);
    *(undefined1 *)((longlong)puVar4 + param_3) = 0;
    if ((uVar6 & 1) != 0) {
      FUN_140004d10(pvVar1);
    }
    *param_1 = uVar5 | 1;
    param_1[1] = param_3;
    param_1[2] = (ulonglong)puVar4;
  }
  else {
    if ((uVar5 & 1) == 0) {
      puVar4 = (undefined8 *)((longlong)param_1 + 1);
    }
    else {
      puVar4 = (undefined8 *)param_1[2];
    }
    FUN_14000ff70(puVar4,param_2,param_3);
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)param_3 * '\x02';
    }
    else {
      param_1[1] = param_3;
    }
    *(undefined1 *)((longlong)puVar4 + param_3) = 0;
  }
  return param_1;
}

