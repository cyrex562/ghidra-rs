
undefined8 sqlite3UpsertAnalyzeTarget(undefined8 param_1,long param_2,long *param_3)

{
  uint uVar1;
  ushort uVar2;
  short sVar3;
  int iVar4;
  uint uVar5;
  undefined8 uVar6;
  int iVar7;
  ulong uVar8;
  char *pcVar9;
  char *pcVar10;
  uint *puVar11;
  long lVar12;
  uint *puVar13;
  ulong uVar14;
  undefined1 local_150 [16];
  undefined8 local_140;
  undefined8 uStack_138;
  char *local_130;
  undefined8 uStack_128;
  undefined8 local_120;
  undefined8 uStack_118;
  undefined8 local_110;
  undefined8 uStack_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 uStack_e0;
  undefined8 uStack_d8;
  long local_d0;
  undefined8 uStack_c8;
  undefined8 uStack_c0;
  undefined8 uStack_b8;
  undefined8 local_a8;
  long lStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 local_78;
  
  iVar7 = 0;
  local_78 = 0;
  uStack_90 = 0;
  local_98 = 0;
  uStack_80 = 0;
  uStack_88 = 0;
  local_a8 = param_1;
  lStack_a0 = param_2;
  do {
    if (*param_3 == 0) {
      return 0;
    }
    uVar6 = sqlite3ResolveExprListNames(&local_a8);
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    iVar4 = sqlite3ResolveExprNames(&local_a8,param_3[1]);
    if (iVar4 != 0) {
      return 1;
    }
    puVar13 = (uint *)*param_3;
    uVar1 = *(uint *)(param_2 + 0x48);
    if ((((*(char *)(*(long *)(param_2 + 0x28) + 0x30) < '\0') || (*puVar13 != 1)) ||
        (**(char **)(puVar13 + 2) != -0x5a)) || (*(short *)(*(char **)(puVar13 + 2) + 0x30) != -1))
    {
      uStack_138 = 0;
      uStack_128 = 0;
      uStack_108 = 0;
      local_110 = 0;
      uStack_100 = 0;
      uStack_e8 = 0;
      local_f0 = 0;
      uStack_d8 = 0;
      uStack_e0 = 0;
      uStack_c8 = 0;
      uStack_b8 = 0;
      uStack_c0 = 0;
      uStack_118 = 0;
      local_120 = 0;
      local_140 = 0x70;
      lVar12 = *(long *)(*(long *)(param_2 + 0x28) + 0x10);
      local_d0 = (ulong)uVar1 << 0x20;
      local_f8 = 0xa6;
      local_130 = (char *)&local_f8;
      for (; lVar12 != 0; lVar12 = *(long *)(lVar12 + 0x28)) {
        if ((*(char *)(lVar12 + 0x62) != '\0') &&
           (uVar2 = *(ushort *)(lVar12 + 0x5e), *puVar13 == (uint)uVar2)) {
          if (*(long *)(lVar12 + 0x48) != 0) {
            if ((param_3[1] == 0) ||
               (iVar4 = sqlite3ExprCompare(param_1,param_3[1],*(long *)(lVar12 + 0x48),uVar1),
               iVar4 != 0)) goto LAB_010e32cc;
            uVar2 = *(ushort *)(lVar12 + 0x5e);
          }
          if (uVar2 != 0) {
            uVar8 = 0;
            do {
              uStack_138 = *(undefined8 *)(*(long *)(lVar12 + 0x40) + uVar8 * 8);
              sVar3 = *(short *)(*(long *)(lVar12 + 8) + uVar8 * 2);
              if (sVar3 == -2) {
                pcVar9 = *(char **)(*(long *)(lVar12 + 0x50) + uVar8 * 0x18 + 8);
                pcVar10 = pcVar9;
                if (*pcVar9 != 'p') {
                  pcVar10 = (char *)&local_140;
                  local_130 = pcVar9;
                }
              }
              else {
                pcVar10 = (char *)&local_140;
                uStack_c8 = CONCAT62(uStack_c8._2_6_,sVar3);
                local_130 = (char *)&local_f8;
              }
              puVar11 = puVar13 + 2;
              uVar14 = (ulong)uVar2;
              while( true ) {
                uVar5 = sqlite3ExprCompare(param_1,*(undefined8 *)puVar11,pcVar10,uVar1);
                if (uVar5 < 2) break;
                uVar14 = uVar14 - 1;
                puVar11 = puVar11 + 6;
                if (uVar14 == 0) goto LAB_010e32cc;
              }
              uVar8 = uVar8 + 1;
            } while (uVar8 != uVar2);
          }
          param_3[7] = lVar12;
          break;
        }
LAB_010e32cc:
      }
      if (param_3[7] == 0) {
        if ((iVar7 == 0) && (param_3[4] == 0)) {
          local_150[0] = 0;
        }
        else {
          sqlite3_snprintf(0x10,local_150,&DAT_01005e3c,iVar7 + 1);
        }
        sqlite3ErrorMsg(param_1,
                        "%sON CONFLICT clause does not match any PRIMARY KEY or UNIQUE constraint",
                        local_150);
        return 1;
      }
    }
    param_3 = (long *)param_3[4];
    iVar7 = iVar7 + 1;
    if (param_3 == (long *)0x0) {
      return 0;
    }
  } while( true );
}

