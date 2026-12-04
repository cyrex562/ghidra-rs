
ulonglong * FUN_14000b340(ulonglong *param_1,undefined8 *param_2,byte *param_3,undefined8 param_4)

{
  ulonglong uVar1;
  byte bVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  bool bVar7;
  byte *pbVar8;
  byte *pbVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  
  puVar5 = param_2;
  puVar6 = param_2;
  pbVar8 = param_3;
  uVar3 = FUN_14000f200((longlong)param_2);
  bVar2 = *param_3;
  if ((bVar2 & 1) == 0) {
    uVar11 = (ulonglong)(bVar2 >> 1);
  }
  else {
    uVar11 = *(ulonglong *)(param_3 + 8);
  }
  uVar1 = uVar11 + uVar3;
  if (0xfffffffffffffff6 < uVar1) {
                    /* WARNING: Subroutine does not return */
    FUN_140007db0(puVar5,puVar6,pbVar8,param_4);
  }
  pbVar9 = *(byte **)(param_3 + 0x10);
  if (uVar1 < 0x17) {
    bVar7 = false;
    *(char *)param_1 = (char)uVar1 * '\x02';
    puVar5 = (undefined8 *)param_1[2];
  }
  else {
    uVar4 = (uVar1 & 0xfffffffffffffff8) + 8;
    uVar10 = 0x1a;
    if (uVar4 != 0x18) {
      uVar10 = uVar4;
    }
    puVar5 = (undefined8 *)FUN_140004c30(uVar10,puVar6,pbVar8,param_4);
    *param_1 = uVar10 | 1;
    param_1[1] = uVar1;
    param_1[2] = (ulonglong)puVar5;
    bVar7 = true;
  }
  if ((bVar2 & 1) == 0) {
    pbVar9 = param_3 + 1;
  }
  puVar6 = (undefined8 *)((longlong)param_1 + 1);
  if (bVar7) {
    puVar6 = puVar5;
  }
  FUN_14000ff70(puVar6,param_2,uVar3);
  FUN_14000ff70((undefined8 *)((longlong)puVar6 + uVar3),(undefined8 *)pbVar9,uVar11);
  *(undefined1 *)(uVar11 + (longlong)((longlong)puVar6 + uVar3)) = 0;
  return param_1;
}

