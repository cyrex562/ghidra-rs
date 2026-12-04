
ulonglong * FUN_140006d40(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined8 param_4)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  undefined8 *puVar7;
  ulonglong uVar8;
  
  if (param_2 != 0) {
    uVar6 = *param_1;
    uVar3 = (uVar6 & 0xfffffffffffffffe) - 1;
    uVar4 = 0x16;
    if ((*param_1 & 1) != 0) {
      uVar4 = uVar3;
    }
    if ((uVar6 & 1) == 0) {
      uVar8 = (ulonglong)((uint)(uVar6 >> 1) & 0x7f);
    }
    else {
      uVar8 = param_1[1];
    }
    if (uVar4 - uVar8 < param_2) {
      uVar1 = uVar8 + param_2;
      if (0xfffffffffffffff6 < uVar1) {
                    /* WARNING: Subroutine does not return */
        FUN_140007db0(uVar6,uVar4 - uVar8,param_3,param_4);
      }
      if ((uVar6 & 1) == 0) {
        uVar3 = 0x16;
      }
      uVar6 = uVar3 * 2;
      if (uVar3 * 2 < uVar1) {
        uVar6 = uVar1;
      }
      uVar4 = 0xfffffffffffffff8;
      if (uVar3 < 0x7ffffffffffffff4) {
        uVar4 = (uVar6 & 0xfffffffffffffff8) + 8;
      }
      uVar6 = 0x1a;
      if (uVar4 != 0x18) {
        uVar6 = uVar4;
      }
      puVar5 = (undefined8 *)FUN_140004c30(uVar6,0x7ffffffffffffff3,param_3,param_4);
      uVar4 = *param_1;
      puVar2 = (undefined8 *)param_1[2];
      if (uVar8 != 0) {
        puVar7 = (undefined8 *)((longlong)param_1 + 1);
        if ((uVar4 & 1) != 0) {
          puVar7 = puVar2;
        }
        FUN_14000ff70(puVar5,puVar7,uVar8);
      }
      if ((uVar4 & 1) != 0) {
        FUN_140004d10(puVar2);
      }
      *param_1 = uVar6 | 1;
      param_1[2] = (ulonglong)puVar5;
      param_1[1] = uVar8;
      param_3 = param_3 & 0xff;
    }
    else if ((uVar6 & 1) == 0) {
      puVar5 = (undefined8 *)((longlong)param_1 + 1);
    }
    else {
      puVar5 = (undefined8 *)param_1[2];
    }
    uVar6 = uVar8 + param_2;
    FUN_14000f280((undefined1 (*) [16])(uVar8 + (longlong)puVar5),(uint)param_3,param_2);
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar6 * '\x02';
    }
    else {
      param_1[1] = uVar6;
    }
    *(undefined1 *)((longlong)puVar5 + uVar6) = 0;
  }
  return param_1;
}

