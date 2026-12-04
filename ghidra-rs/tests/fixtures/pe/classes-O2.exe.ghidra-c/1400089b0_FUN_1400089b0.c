
ulonglong *
FUN_1400089b0(ulonglong *param_1,undefined8 *param_2,ulonglong param_3,undefined8 param_4)

{
  void *pvVar1;
  ulonglong uVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  if (param_3 < 0x17) {
    *(char *)param_1 = (char)param_3 * '\x02';
    FUN_14000ff70((undefined8 *)((longlong)param_1 + 1),param_2,param_3);
    *(undefined1 *)((longlong)param_1 + param_3 + 1) = 0;
  }
  else {
    if (0xfffffffffffffff6 < param_3) {
                    /* WARNING: Subroutine does not return */
      FUN_140007db0(param_1,param_2,param_3,param_4);
    }
    uVar4 = 0x16;
    if ((*param_1 & 1) != 0) {
      uVar4 = (*param_1 & 0xfffffffffffffffe) - 1;
    }
    uVar2 = uVar4 * 2;
    if (uVar4 * 2 < param_3) {
      uVar2 = param_3;
    }
    uVar5 = 0xfffffffffffffff8;
    if (uVar4 < 0x7ffffffffffffff4) {
      uVar5 = (uVar2 & 0xfffffffffffffff8) + 8;
    }
    uVar4 = 0x1a;
    if (uVar5 != 0x18) {
      uVar4 = uVar5;
    }
    puVar3 = (undefined8 *)FUN_140004c30(uVar4,0x7ffffffffffffff3,param_3,param_4);
    uVar2 = *param_1;
    pvVar1 = (void *)param_1[2];
    FUN_140010230(puVar3,param_2,param_3);
    *(undefined1 *)((longlong)puVar3 + param_3) = 0;
    if ((uVar2 & 1) != 0) {
      FUN_140004d10(pvVar1);
    }
    *param_1 = uVar4 | 1;
    param_1[1] = param_3;
    param_1[2] = (ulonglong)puVar3;
  }
  return param_1;
}

