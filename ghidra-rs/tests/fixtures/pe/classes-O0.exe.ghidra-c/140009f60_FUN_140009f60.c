
ulonglong * FUN_140009f60(ulonglong *param_1,ulonglong param_2,ulonglong param_3,ulonglong param_4)

{
  ulonglong uVar1;
  byte bVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  undefined8 *puVar8;
  ulonglong uVar9;
  
  bVar2 = (byte)*param_1;
  if ((bVar2 & 1) == 0) {
    uVar9 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar9 = param_1[1];
  }
  if (uVar9 < param_2) {
                    /* WARNING: Subroutine does not return */
    FUN_140009340((ulonglong)bVar2,param_2,param_3,param_4);
  }
  if (param_3 != 0) {
    uVar7 = *param_1;
    uVar4 = (uVar7 & 0xfffffffffffffffe) - 1;
    uVar5 = 0x16;
    if ((bVar2 & 1) != 0) {
      uVar5 = uVar4;
    }
    if (uVar5 - uVar9 < param_3) {
      uVar1 = param_3 + uVar9;
      if (0xfffffffffffffff6 < uVar1) {
                    /* WARNING: Subroutine does not return */
        FUN_14000a7c0(uVar5 - uVar9,uVar7,uVar1,param_4);
      }
      if ((uVar7 & 1) == 0) {
        uVar4 = 0x16;
      }
      uVar7 = uVar4 * 2;
      if (uVar4 * 2 < uVar1) {
        uVar7 = uVar1;
      }
      uVar5 = 0xfffffffffffffff8;
      if (uVar4 < 0x7ffffffffffffff4) {
        uVar5 = (uVar7 & 0xfffffffffffffff8) + 8;
      }
      uVar7 = 0x1a;
      if (uVar5 != 0x18) {
        uVar7 = uVar5;
      }
      puVar6 = (undefined8 *)FUN_140007640(uVar7,0x7ffffffffffffff3,uVar1,param_4);
      uVar5 = *param_1;
      puVar3 = (undefined8 *)param_1[2];
      puVar8 = (undefined8 *)((longlong)param_1 + 1);
      if ((uVar5 & 1) != 0) {
        puVar8 = puVar3;
      }
      if (param_2 != 0) {
        FUN_140012980(puVar6,puVar8,param_2);
      }
      if (uVar9 - param_2 != 0) {
        FUN_140012980((undefined8 *)((longlong)puVar6 + param_3 + param_2),
                      (undefined8 *)((longlong)puVar8 + param_2),uVar9 - param_2);
      }
      if ((uVar5 & 1) != 0) {
        FUN_140007720(puVar3);
      }
      *param_1 = uVar7 | 1;
      param_1[2] = (ulonglong)puVar6;
      param_1[1] = param_3 + uVar9;
      param_4 = param_4 & 0xff;
    }
    else {
      if ((uVar7 & 1) == 0) {
        puVar6 = (undefined8 *)((longlong)param_1 + 1);
      }
      else {
        puVar6 = (undefined8 *)param_1[2];
      }
      if (uVar9 - param_2 != 0) {
        FUN_140012980((undefined8 *)((longlong)((longlong)puVar6 + param_2) + param_3),
                      (undefined8 *)((longlong)puVar6 + param_2),uVar9 - param_2);
        param_4 = param_4 & 0xffffffff;
      }
    }
    FUN_140011c90((undefined1 (*) [16])(param_2 + (longlong)puVar6),(uint)param_4,param_3);
    uVar9 = uVar9 + param_3;
    if ((*param_1 & 1) == 0) {
      *(char *)param_1 = (char)uVar9 * '\x02';
    }
    else {
      param_1[1] = uVar9;
    }
    *(undefined1 *)((longlong)puVar6 + uVar9) = 0;
  }
  return param_1;
}

