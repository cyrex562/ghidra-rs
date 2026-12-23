
void FUN_140089760(ulonglong *param_1,longlong param_2,undefined8 *param_3,undefined8 param_4)

{
  byte *pbVar1;
  char cVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  char *pcVar6;
  uint *puVar7;
  undefined8 *puVar8;
  byte *pbVar9;
  undefined8 *puVar10;
  undefined1 uVar11;
  undefined7 uVar12;
  longlong lVar13;
  ulonglong uVar14;
  undefined8 *puVar15;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  byte *local_68;
  ulonglong local_60;
  longlong local_58;
  ulonglong *local_50;
  undefined1 local_41;
  
  uVar11 = (undefined1)param_4;
  uVar12 = (undefined7)((ulonglong)param_4 >> 8);
  uVar14 = *param_1;
  if (*(char *)(uVar14 + 99) == '\0') {
    local_88 = 0;
    uStack_80 = 0;
    local_98 = 0;
    uStack_90 = 0;
    local_a8 = 0;
    local_78 = 0;
    uStack_a0 = param_3[5];
    if (0 < *(short *)(param_2 + 0x36)) {
      puVar10 = (undefined8 *)(param_3[4] + 8);
      puVar15 = *(undefined8 **)(param_2 + 8);
      lVar13 = 0;
      local_60 = uVar14;
      local_58 = param_2;
      local_50 = param_1;
      local_41 = uVar11;
      do {
        *(uint *)(param_2 + 0x30) =
             *(uint *)(param_2 + 0x30) | *(ushort *)((longlong)puVar15 + 0x12) & 0x62;
        pbVar1 = (byte *)*puVar10;
        pbVar9 = pbVar1;
        pcVar6 = FUN_140089930(&local_a8,(char *)pbVar1);
        local_68 = pbVar1;
        puVar7 = FUN_14007bd30((char *)pbVar1,pbVar9,param_3,CONCAT71(uVar12,uVar11));
        cVar2 = (char)puVar7;
        *(char *)((longlong)puVar15 + 0xc) = cVar2;
        if (pcVar6 != (char *)0x0) {
          uVar4 = FUN_1400d1d60((longlong)pcVar6);
          puVar8 = (undefined8 *)*puVar15;
          if (puVar8 == (undefined8 *)0x0) {
            uVar14 = 0;
          }
          else {
            uVar5 = FUN_1400d1d60((longlong)puVar8);
            uVar14 = (ulonglong)(uVar5 & 0x3fffffff);
          }
          param_3 = (undefined8 *)((uVar4 & 0x3fffffff) + uVar14 + 2);
          puVar8 = FUN_140032fe0(local_60,puVar8,(ulonglong)param_3);
          *puVar15 = puVar8;
          if (puVar8 == (undefined8 *)0x0) {
            uVar3 = *(ushort *)((longlong)puVar15 + 0x12) & 0xfdfb;
          }
          else {
            param_3 = (undefined8 *)((ulonglong)(uVar4 & 0x3fffffff) + 1);
            FUN_1400d2d90((undefined8 *)((longlong)puVar8 + uVar14 + 1),(undefined8 *)pcVar6,
                          (ulonglong)param_3);
            uVar3 = *(ushort *)((longlong)puVar15 + 0x12) | 4;
          }
          *(ushort *)((longlong)puVar15 + 0x12) = uVar3;
          cVar2 = *(char *)((longlong)puVar15 + 0xc);
          param_2 = local_58;
          uVar14 = local_60;
        }
        if (cVar2 < 'A') {
          *(undefined1 *)((longlong)puVar15 + 0xc) = local_41;
        }
        puVar8 = FUN_140055ee0(local_50,local_68);
        if (puVar8 != (undefined8 *)0x0) {
          param_3 = (undefined8 *)*puVar8;
          FUN_140089a80(uVar14,puVar15,param_3);
        }
        lVar13 = lVar13 + 1;
        puVar15 = puVar15 + 3;
        puVar10 = puVar10 + 4;
      } while (lVar13 < *(short *)(param_2 + 0x36));
    }
    *(undefined2 *)(param_2 + 0x3c) = 1;
  }
  return;
}

