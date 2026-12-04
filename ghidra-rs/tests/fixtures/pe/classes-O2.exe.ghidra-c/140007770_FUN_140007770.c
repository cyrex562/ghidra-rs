
byte * FUN_140007770(ulonglong *param_1,byte *param_2,byte param_3)

{
  byte bVar1;
  undefined8 *puVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  byte *pbVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined8 *puVar9;
  byte *pbVar10;
  ulonglong uVar11;
  
  bVar1 = (byte)*param_1;
  uVar6 = *param_1;
  uVar3 = (uVar6 & 0xfffffffffffffffe) - 1;
  uVar8 = 0x16;
  if ((bVar1 & 1) == 0) {
    uVar11 = (ulonglong)(bVar1 >> 1);
  }
  else {
    uVar11 = param_1[1];
    uVar8 = uVar3;
  }
  pbVar10 = (byte *)param_1[2];
  if ((bVar1 & 1) == 0) {
    pbVar10 = (byte *)((longlong)param_1 + 1);
  }
  uVar7 = (longlong)param_2 - (longlong)pbVar10;
  if (uVar8 == uVar11) {
    uVar4 = uVar11 + 1;
    if (0xfffffffffffffff6 < uVar4) {
                    /* WARNING: Subroutine does not return */
      FUN_140007db0(uVar6,uVar4,uVar8,(ulonglong)bVar1);
    }
    if ((uVar6 & 1) == 0) {
      uVar3 = 0x16;
    }
    uVar6 = uVar3 * 2;
    if (uVar3 * 2 < uVar4) {
      uVar6 = uVar4;
    }
    uVar4 = 0xfffffffffffffff8;
    if (uVar3 < 0x7ffffffffffffff4) {
      uVar4 = (uVar6 & 0xfffffffffffffff8) + 8;
    }
    uVar6 = 0x1a;
    if (uVar4 != 0x18) {
      uVar6 = uVar4;
    }
    pbVar5 = (byte *)FUN_140004c30(uVar6,0x7ffffffffffffff3,uVar8,(ulonglong)bVar1);
    uVar8 = *param_1;
    puVar2 = (undefined8 *)param_1[2];
    puVar9 = puVar2;
    if ((uVar8 & 1) == 0) {
      puVar9 = (undefined8 *)((longlong)param_1 + 1);
    }
    if (param_2 != pbVar10) {
      FUN_14000ff70((undefined8 *)pbVar5,puVar9,uVar7);
    }
    if (uVar11 - uVar7 != 0) {
      FUN_14000ff70((undefined8 *)(pbVar5 + uVar7 + 1),(undefined8 *)((longlong)puVar9 + uVar7),
                    uVar11 - uVar7);
    }
    if ((uVar8 & 1) != 0) {
      FUN_140004d10(puVar2);
    }
    *param_1 = uVar6 | 1;
    param_1[2] = (ulonglong)pbVar5;
    param_1[1] = uVar11 + 1;
  }
  else {
    pbVar5 = (byte *)param_1[2];
    if ((uVar6 & 1) == 0) {
      pbVar5 = (byte *)((longlong)param_1 + 1);
    }
    if (uVar11 - uVar7 != 0) {
      FUN_14000ff70((undefined8 *)(pbVar5 + uVar7 + 1),(undefined8 *)(pbVar5 + uVar7),uVar11 - uVar7
                   );
    }
  }
  uVar6 = (longlong)param_1 + 1;
  pbVar5[uVar7] = param_3;
  pbVar5[uVar11 + 1] = 0;
  uVar8 = *param_1;
  if ((uVar8 & 1) == 0) {
    *(char *)param_1 = (char)(uVar11 + 1) * '\x02';
  }
  else {
    param_1[1] = uVar11 + 1;
  }
  if ((uVar8 & 1) != 0) {
    uVar6 = param_1[2];
  }
  return (byte *)(uVar7 + uVar6);
}

