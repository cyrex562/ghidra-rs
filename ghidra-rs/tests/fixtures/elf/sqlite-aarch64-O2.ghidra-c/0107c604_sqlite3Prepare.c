
ulong sqlite3Prepare(long param_1,____const_u8 param_2,uint param_3,uint param_4,undefined8 param_5,
                    undefined8 *param_6,long *param_7)

{
  uint uVar1;
  char cVar2;
  ushort uVar3;
  int iVar4;
  long lVar5;
  ulong uVar6;
  ____u8 puVar7;
  long lVar8;
  long lVar9;
  undefined8 uVar10;
  uint *puVar11;
  undefined8 *puVar12;
  undefined8 *puVar13;
  undefined8 *puVar14;
  usize len;
  long lVar15;
  long local_1f0;
  undefined8 uStack_1e8;
  undefined8 *local_1e0;
  undefined8 local_1d8;
  ulong local_1d0;
  undefined8 uStack_1c8;
  undefined8 uStack_1c0;
  undefined8 uStack_1b8;
  undefined8 local_1b0;
  undefined8 uStack_1a8;
  undefined8 uStack_1a0;
  undefined8 uStack_198;
  undefined8 local_190;
  undefined8 uStack_188;
  undefined8 uStack_180;
  undefined8 uStack_178;
  undefined8 local_170;
  undefined8 uStack_168;
  undefined8 uStack_160;
  undefined8 uStack_158;
  undefined8 local_150;
  undefined8 uStack_148;
  undefined8 uStack_140;
  undefined8 uStack_138;
  undefined8 local_130;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 uStack_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  ____const_u8 puStack_c0;
  undefined8 uStack_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 local_88;
  undefined8 *puStack_80;
  undefined8 uStack_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 *local_48;
  
  local_48 = (undefined8 *)0x0;
  local_130 = 0;
  uStack_1e8 = 0;
  local_1f0 = 0;
  local_1d8 = 0;
  local_1e0 = (undefined8 *)0x0;
  uStack_1c8 = 0;
  local_1d0 = 0;
  uStack_1b8 = 0;
  uStack_1c0 = 0;
  uStack_1a8 = 0;
  local_1b0 = 0;
  uStack_198 = 0;
  uStack_1a0 = 0;
  uStack_188 = 0;
  local_190 = 0;
  uStack_178 = 0;
  uStack_180 = 0;
  uStack_168 = 0;
  local_170 = 0;
  uStack_158 = 0;
  uStack_160 = 0;
  uStack_148 = 0;
  local_150 = 0;
  uStack_138 = 0;
  uStack_140 = 0;
  uStack_e0 = 0;
  local_e8 = 0;
  uStack_d0 = 0;
  uStack_d8 = 0;
  puStack_c0 = (____const_u8)0x0;
  uStack_b0 = 0;
  uStack_b8 = 0;
  uStack_a0 = 0;
  local_a8 = 0;
  uStack_90 = 0;
  uStack_98 = 0;
  puStack_80 = (undefined8 *)0x0;
  local_88 = 0;
  uStack_70 = 0;
  uStack_78 = 0;
  uStack_f0 = 0;
  local_f8 = 0;
  local_68 = 0;
  if ((param_4 & 1) != 0) {
    *(undefined2 *)(param_1 + 0x19c) = 0;
    local_1d0 = 0x100000000;
    *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
  }
  local_1d0 = (ulong)CONCAT15((char)(param_4 >> 2),(undefined5)local_1d0) & 0xffff01ffffffffff;
  local_c8 = param_5;
  if ((*(char *)(param_1 + 0x6b) == '\0') && (uVar1 = *(uint *)(param_1 + 0x28), 0 < (int)uVar1)) {
    lVar5 = *(long *)(param_1 + 0x20);
    uVar6 = 0;
    do {
      puVar14 = (undefined8 *)(lVar5 + uVar6 * 0x20);
      puVar12 = (undefined8 *)puVar14[1];
      if (puVar12 != (undefined8 *)0x0) {
        lVar8 = puVar12[1];
        cVar2 = *(char *)((long)puVar12 + 0x11);
        *(undefined8 *)(lVar8 + 8) = *puVar12;
        if (cVar2 != '\0') {
          if ((*(undefined8 **)(lVar8 + 0x80) != puVar12) &&
             ((*(ushort *)(lVar8 + 0x28) >> 6 & 1) != 0)) {
LAB_0107c7d8:
            uVar6 = 0x106;
            sqlite3ErrorWithMsg(param_1,0x106,"database schema is locked: %s",*puVar14);
            goto LAB_0107cc94;
          }
          for (puVar13 = *(undefined8 **)(lVar8 + 0x78); puVar13 != (undefined8 *)0x0;
              puVar13 = (undefined8 *)puVar13[2]) {
            if ((((undefined8 *)*puVar13 != puVar12) && (*(int *)(puVar13 + 1) == 1)) &&
               (*(char *)((long)puVar13 + 0xc) != '\x01')) goto LAB_0107c7d8;
          }
        }
      }
      uVar6 = uVar6 + 1;
    } while (uVar6 != uVar1);
  }
  lVar5 = *(long *)(param_1 + 0x240);
  if (lVar5 != 0) {
    lVar8 = *(long *)(param_1 + 8);
    *(undefined8 *)(param_1 + 0x240) = 0;
    for (; lVar8 != 0; lVar8 = *(long *)(lVar8 + 0x10)) {
      *(ushort *)(lVar8 + 0xce) = *(ushort *)(lVar8 + 0xce) & 0xfffc | 1;
    }
    do {
      lVar5 = *(long *)(lVar5 + 0x28);
      sqlite3VtabUnlock();
    } while (lVar5 != 0);
  }
  local_1f0 = param_1;
  if (((int)param_3 < 0) || ((param_3 != 0 && (param_2[(ulong)param_3 - 1] == 0)))) {
    sqlite3RunParser(&local_1f0,param_2,&local_48);
  }
  else {
    if (*(int *)(param_1 + 0x8c) < (int)param_3) {
      sqlite3ErrorWithMsg(param_1,0x12,"statement too long");
      uVar6 = apiHandleError(param_1,0x12);
      uVar6 = uVar6 & 0xffffffff;
LAB_0107cc94:
      sqlite3ParserReset(&local_1f0);
      return uVar6;
    }
    uVar6 = (ulong)param_3;
    if ((param_2 == (____const_u8)0x0) ||
       (puVar7 = (____u8)sqlite3DbMallocRawNN(param_1,uVar6 + 1), puVar7 == (____u8)0x0)) {
      puStack_c0 = param_2 + uVar6;
    }
    else {
      memcpyFast(puVar7,param_2,uVar6);
      puVar7[uVar6] = 0;
      sqlite3RunParser(&local_1f0,puVar7,&local_48);
      puStack_c0 = param_2 + ((long)puStack_c0 - (long)puVar7);
      if (*(long *)(param_1 + 0x2f8) == 0) {
        if (puVar7 < *(____u8 *)(param_1 + 0x1e8)) {
          if (puVar7 < *(____u8 *)(param_1 + 0x1d8)) {
            if (puVar7 < *(____u8 *)(param_1 + 0x1e0)) goto LAB_0107ccf4;
            uVar10 = *(undefined8 *)(param_1 + 0x1c0);
            *(____u8 *)(param_1 + 0x1c0) = puVar7;
            *(undefined8 *)puVar7 = uVar10;
          }
          else {
            uVar10 = *(undefined8 *)(param_1 + 0x1d0);
            *(____u8 *)(param_1 + 0x1d0) = puVar7;
            *(undefined8 *)puVar7 = uVar10;
          }
        }
        else {
LAB_0107ccf4:
          if (sqlite3Config != 0) {
            iVar4 = (*DAT_01118580)(puVar7);
            sqlite3Stat = sqlite3Stat - iVar4;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar7);
        }
      }
      else {
        measureAllocationSize(param_1,puVar7);
      }
    }
  }
  puVar14 = local_1e0;
  if (param_7 != (long *)0x0) {
    *param_7 = (long)puStack_c0;
  }
  if ((*(char *)(param_1 + 0xc5) == '\0') && (local_1e0 != (undefined8 *)0x0)) {
    *(char *)((long)local_1e0 + 0xcc) = (char)param_4;
    if ((param_4 >> 7 & 1) == 0) {
      *(undefined4 *)((long)local_1e0 + 0x11c) = 0;
    }
    if (param_2 == (____const_u8)0x0) {
      puVar7 = (____u8)0x0;
    }
    else {
      len = (usize)((int)puStack_c0 - (int)param_2);
      puVar7 = (____u8)sqlite3DbMallocRawNN(*local_1e0,len + 1);
      if (puVar7 != (____u8)0x0) {
        memcpyFast(puVar7,param_2,len);
        puVar7[len] = 0;
      }
    }
    puVar14[0x1f] = puVar7;
  }
  lVar5 = local_1f0;
  if (*(char *)(param_1 + 99) == '\0') {
    if (((int)local_1d8 != 0) && ((int)local_1d8 != 0x65)) goto LAB_0107c8e4;
    lVar5 = *(long *)(param_1 + 0x188);
    *(undefined4 *)(param_1 + 0x50) = 0;
    *param_6 = local_1e0;
    if (lVar5 != 0) {
      if ((*(ushort *)(lVar5 + 8) & 0x2400) == 0) {
        uVar6 = 0;
        *(undefined2 *)(lVar5 + 8) = 1;
        puVar14 = puStack_80;
      }
      else {
        vdbeMemClearExternAndSetNull();
        uVar6 = 0;
        puVar14 = puStack_80;
      }
      goto joined_r0x0107cbd0;
    }
  }
  else {
    local_1d8._0_6_ = (uint6)(uint5)local_1d8;
    local_1d8 = CONCAT44(local_1d8._4_4_,7);
LAB_0107c8e4:
    if ((local_1d8._5_1_ != '\0') && (0 < *(int *)(local_1f0 + 0x28))) {
      lVar8 = 0;
      do {
        lVar9 = *(long *)(lVar5 + 0x20);
        puVar14 = *(undefined8 **)(lVar9 + lVar8 * 0x20 + 8);
        if (puVar14 != (undefined8 *)0x0) {
          cVar2 = *(char *)(puVar14 + 2);
          if (cVar2 == '\0') {
            iVar4 = sqlite3BtreeBeginTrans(puVar14,0,0);
            if (iVar4 != 0) {
              if ((iVar4 == 7) || (iVar4 == 0xc0a)) {
                if ((*(char *)(lVar5 + 99) == '\0') && (*(char *)(lVar5 + 100) == '\0')) {
                  *(undefined1 *)(lVar5 + 99) = 1;
                  if (0 < *(int *)(lVar5 + 0xdc)) {
                    *(undefined4 *)(lVar5 + 400) = 1;
                  }
                  *(undefined2 *)(lVar5 + 0x19c) = 0;
                  *(int *)(lVar5 + 0x198) = *(int *)(lVar5 + 0x198) + 1;
                  if (*(long *)(lVar5 + 0x158) != 0) {
                    *(undefined4 *)(*(long *)(lVar5 + 0x158) + 0x18) = 7;
                  }
                }
                local_1d8 = CONCAT44(local_1d8._4_4_,7);
              }
              break;
            }
            lVar9 = *(long *)(lVar5 + 0x20);
          }
          lVar15 = puVar14[1];
          *(undefined8 *)(lVar15 + 8) = *puVar14;
          puVar11 = *(uint **)(lVar9 + lVar8 * 0x20 + 0x18);
          uVar1 = *(uint *)(*(long *)(*(long *)(lVar15 + 0x18) + 0x50) + 0x28);
          uVar1 = (uVar1 & 0xff00ff00) >> 8 | (uVar1 & 0xff00ff) << 8;
          if ((uVar1 >> 0x10 | uVar1 << 0x10) != *puVar11) {
            lVar9 = *(long *)(lVar9 + 0x38);
            iVar4 = *(int *)(lVar5 + 0x48);
            *(ushort *)((long)puVar11 + 0x72) = *(ushort *)((long)puVar11 + 0x72) | 8;
            uVar3 = *(ushort *)(lVar9 + 0x72);
            *(uint *)(lVar5 + 0x2c) = *(uint *)(lVar5 + 0x2c) & 0xffffffef;
            *(ushort *)(lVar9 + 0x72) = uVar3 | 8;
            if ((iVar4 == 0) && (iVar4 = *(int *)(lVar5 + 0x28), 0 < iVar4)) {
              lVar9 = 0;
              lVar15 = 0x18;
              do {
                if ((*(ushort *)(*(long *)(*(long *)(lVar5 + 0x20) + lVar15) + 0x72) >> 3 & 1) != 0)
                {
                  sqlite3SchemaClear();
                  iVar4 = *(int *)(lVar5 + 0x28);
                }
                lVar9 = lVar9 + 1;
                lVar15 = lVar15 + 0x20;
              } while (lVar9 < iVar4);
            }
            local_1d8 = CONCAT44(local_1d8._4_4_,0x11);
          }
          if (cVar2 == '\0') {
            *(undefined8 *)(puVar14[1] + 8) = *puVar14;
            iVar4 = sqlite3BtreeCommitPhaseOne(puVar14,0);
            if (iVar4 == 0) {
              sqlite3BtreeCommitPhaseTwo(puVar14,0);
            }
          }
        }
        lVar8 = lVar8 + 1;
      } while (lVar8 < *(int *)(lVar5 + 0x28));
    }
    puVar14 = local_1e0;
    if (local_1e0 != (undefined8 *)0x0) {
      if ((*(int *)((long)local_1e0 + 0x24) == 0x319c2973) ||
         (*(int *)((long)local_1e0 + 0x24) == 0x2df20da3)) {
        sqlite3VdbeReset(local_1e0);
      }
      sqlite3VdbeDelete(puVar14);
    }
    puVar14 = local_48;
    uVar6 = local_1d8 & 0xffffffff;
    if (local_48 != (undefined8 *)0x0) {
      sqlite3ErrorWithMsg(param_1,uVar6,"%s",local_48);
      if (param_1 != 0) {
        if (*(long *)(param_1 + 0x2f8) != 0) {
          measureAllocationSize(param_1,puVar14);
          puVar14 = puStack_80;
          goto joined_r0x0107cbd0;
        }
        if (puVar14 < *(undefined8 **)(param_1 + 0x1e8)) {
          if (puVar14 < *(undefined8 **)(param_1 + 0x1d8)) {
            if (puVar14 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107cb80;
            uVar10 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar14;
          }
          else {
            uVar10 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar14;
          }
          *puVar14 = uVar10;
          puVar14 = puStack_80;
          goto joined_r0x0107cbd0;
        }
      }
LAB_0107cb80:
      if (sqlite3Config != 0) {
        iVar4 = (*DAT_01118580)(puVar14);
        sqlite3Stat = sqlite3Stat - iVar4;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar14);
      puVar14 = puStack_80;
      goto joined_r0x0107cbd0;
    }
    *(int *)(param_1 + 0x50) = (int)local_1d8;
    if (((int)local_1d8 != 0) || (*(long *)(param_1 + 0x188) != 0)) {
      sqlite3ErrorFinish(param_1,uVar6);
      puVar14 = puStack_80;
      goto joined_r0x0107cbd0;
    }
  }
  uVar6 = 0;
  puVar14 = puStack_80;
joined_r0x0107cbd0:
  puStack_80 = puVar14;
  if (puVar14 == (undefined8 *)0x0) goto LAB_0107cc94;
  puStack_80 = (undefined8 *)puVar14[1];
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar14);
      puVar14 = puStack_80;
      goto joined_r0x0107cbd0;
    }
    if (puVar14 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (puVar14 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar14 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_0107cc38;
        uVar10 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar14;
        *puVar14 = uVar10;
        puVar14 = puStack_80;
      }
      else {
        uVar10 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar14;
        *puVar14 = uVar10;
        puVar14 = puStack_80;
      }
      goto joined_r0x0107cbd0;
    }
  }
LAB_0107cc38:
  if (sqlite3Config != 0) {
    iVar4 = (*DAT_01118580)(puVar14);
    sqlite3Stat = sqlite3Stat - iVar4;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar14);
  puVar14 = puStack_80;
  goto joined_r0x0107cbd0;
}

