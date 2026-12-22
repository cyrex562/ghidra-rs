
uint sqlite3InitOne(long param_1,uint param_2,long *param_3,uint param_4)

{
  ushort *puVar1;
  undefined8 *puVar2;
  long lVar3;
  bool bVar4;
  uint uVar5;
  int iVar6;
  uint *puVar7;
  long lVar8;
  undefined8 uVar9;
  uint *puVar10;
  byte bVar11;
  uint uVar12;
  char *pcVar13;
  long lVar14;
  long lVar15;
  long in_FS_OFFSET;
  long local_c8;
  long *local_c0;
  undefined8 local_b8;
  ulong local_b0;
  undefined4 local_a8;
  undefined1 local_98 [16];
  uint local_88;
  char *local_78;
  char *local_70;
  char *pcStack_68;
  char *local_60;
  char *pcStack_58;
  undefined8 local_50;
  long local_40;
  
  pcVar13 = "sqlite_master";
  uVar12 = *(uint *)(param_1 + 0x2c);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_78 = "table";
  if (param_2 == 1) {
    pcVar13 = "sqlite_temp_master";
  }
  *(undefined1 *)(param_1 + 0xc5) = 1;
  local_a8 = 0;
  local_50 = 0;
  local_60 = "1";
  pcStack_58 = "CREATE TABLE x(type text,name text,tbl_name text,rootpage int,sql text)";
  local_b8 = (ulong)param_2;
  local_b0 = (ulong)param_4;
  local_c8 = param_1;
  local_c0 = param_3;
  local_70 = pcVar13;
  pcStack_68 = pcVar13;
  sqlite3InitCallback(&local_c8,5,&local_78,0);
  *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & (uVar12 | 0xffffffbf);
  uVar12 = local_b8._4_4_;
  uVar5 = local_b8._4_4_;
  if (local_b8._4_4_ == 0) {
    lVar14 = (long)(int)param_2 * 0x20;
    lVar15 = *(long *)(param_1 + 0x20) + lVar14;
    puVar2 = *(undefined8 **)(lVar15 + 8);
    if (puVar2 == (undefined8 *)0x0) {
      puVar1 = (ushort *)(*(long *)(*(long *)(param_1 + 0x20) + 0x38) + 0x72);
      *puVar1 = *puVar1 | 1;
      goto LAB_0049162f;
    }
    lVar8 = puVar2[1];
    uVar9 = *puVar2;
    bVar4 = false;
    *(undefined8 *)(lVar8 + 8) = uVar9;
    if (*(char *)(puVar2 + 2) == '\0') {
      uVar5 = sqlite3BtreeBeginTrans(puVar2,0,0);
      if (uVar5 != 0) {
        if (uVar5 == 0x65) {
          pcVar13 = "no more rows available";
        }
        else {
          pcVar13 = "abort due to ROLLBACK";
          if ((uVar5 != 0x204) && (pcVar13 = "another row available", uVar5 != 100)) {
            pcVar13 = "unknown error";
            if (((uVar5 & 0xff) < 0x1d) &&
               (pcVar13 = (&aMsg_69)[uVar5 & 0xff], pcVar13 == (char *)0x0)) {
              pcVar13 = "unknown error";
            }
          }
        }
        if (*param_3 != 0) {
          sqlite3DbFreeNN(param_1);
        }
        lVar15 = sqlite3DbStrDup(param_1,pcVar13);
        *param_3 = lVar15;
        goto LAB_00491610;
      }
      bVar4 = true;
      lVar8 = (*(undefined8 **)(lVar15 + 8))[1];
      uVar9 = **(undefined8 **)(lVar15 + 8);
    }
    lVar3 = *(long *)(*(long *)(lVar8 + 0x18) + 0x50);
    puVar7 = (uint *)(lVar3 + 0x28);
    puVar10 = (uint *)local_98;
    do {
      *(undefined8 *)(lVar8 + 8) = uVar9;
      uVar5 = *puVar7;
      puVar7 = puVar7 + 1;
      *puVar10 = uVar5 >> 0x18 | (uVar5 & 0xff0000) >> 8 | (uVar5 & 0xff00) << 8 | uVar5 << 0x18;
      puVar10 = puVar10 + 1;
    } while ((uint *)(lVar3 + 0x3c) != puVar7);
    if ((*(byte *)(param_1 + 0x33) & 2) != 0) {
      puVar7 = *(uint **)(lVar15 + 0x18);
      local_88 = 0;
      local_98 = (undefined1  [16])0x0;
      *puVar7 = 0;
LAB_00491683:
      bVar11 = *(byte *)(param_1 + 0x60);
LAB_004914a5:
      *(byte *)((long)puVar7 + 0x71) = bVar11;
      if (puVar7[0x1d] == 0) {
        if ((int)local_98._8_4_ < 0) {
          uVar5 = 0x7fffffff;
          if (local_98._8_4_ != 0x80000000) {
            uVar5 = -local_98._8_4_;
          }
        }
        else {
          uVar5 = local_98._8_4_;
          if (local_98._8_4_ == 0) {
            uVar5 = 0xfffff830;
          }
        }
        puVar7[0x1d] = uVar5;
        sqlite3BtreeSetCacheSize_isra_0
                  (**(undefined8 **)(lVar15 + 8),(*(undefined8 **)(lVar15 + 8))[1]);
        puVar7 = *(uint **)(lVar15 + 0x18);
      }
      bVar11 = local_98[4];
      *(byte *)(puVar7 + 0x1c) = bVar11;
      if (bVar11 == 0) {
        *(undefined1 *)(puVar7 + 0x1c) = 1;
      }
      else if (4 < bVar11) {
        if (*param_3 != 0) {
          sqlite3DbFreeNN(param_1);
        }
        pcVar13 = "unsupported file format";
        goto LAB_00491740;
      }
      if ((param_2 == 0) && (3 < (int)local_98._4_4_)) {
        *(ulong *)(param_1 + 0x30) = *(ulong *)(param_1 + 0x30) & 0xfffffffffffffffd;
      }
      local_a8 = *(undefined4 *)(*(long *)(*(long *)(lVar15 + 8) + 8) + 0x40);
      lVar8 = sqlite3MPrintf(param_1,"SELECT*FROM\"%w\".%s ORDER BY rowid",
                             *(undefined8 *)(*(long *)(param_1 + 0x20) + lVar14),pcVar13);
      uVar9 = *(undefined8 *)(param_1 + 0x1f0);
      *(undefined8 *)(param_1 + 0x1f0) = 0;
      uVar5 = sqlite3_exec(param_1,lVar8,sqlite3InitCallback,&local_c8,0);
      *(undefined8 *)(param_1 + 0x1f0) = uVar9;
      if (uVar5 == 0) {
        uVar5 = local_b8._4_4_;
        if (lVar8 != 0) {
          sqlite3DbFreeNN(param_1);
        }
        if (uVar5 != 0) goto LAB_004916ed;
        sqlite3AnalysisLoad(param_1,param_2);
        if (*(char *)(param_1 + 99) == '\0') {
LAB_004915c0:
          puVar1 = (ushort *)(*(long *)(*(long *)(param_1 + 0x20) + 0x18 + lVar14) + 0x72);
          *puVar1 = *puVar1 | 1;
          if (!bVar4) goto LAB_0049162f;
          uVar5 = 0;
          goto LAB_004915d9;
        }
      }
      else {
        if (lVar8 != 0) {
          sqlite3DbFreeNN(param_1);
        }
LAB_004916ed:
        if (*(char *)(param_1 + 99) == '\0') {
          if ((*(byte *)(param_1 + 0x33) & 8) != 0) goto LAB_004915c0;
          if (bVar4) goto LAB_004915d9;
          goto LAB_00491610;
        }
      }
      sqlite3ResetAllSchemasOfConnection(param_1);
      if (bVar4) {
        uVar5 = 7;
        lVar15 = *(long *)(param_1 + 0x20) + lVar14;
        goto LAB_004915d9;
      }
      uVar12 = 7;
      goto LAB_004917b1;
    }
    puVar7 = *(uint **)(lVar15 + 0x18);
    *puVar7 = local_98._0_4_;
    if (local_88 == 0) goto LAB_00491683;
    if ((param_2 == 0) && ((*(byte *)(param_1 + 0x2c) & 0x40) == 0)) {
      uVar5 = local_88 & 3;
      if ((char)uVar5 == '\0') {
        uVar5 = 1;
      }
      *(char *)(param_1 + 0x60) = (char)uVar5;
      uVar9 = sqlite3FindCollSeq_part_0(param_1,uVar5,"BINARY",0);
      bVar11 = *(byte *)(param_1 + 0x60);
      *(undefined8 *)(param_1 + 0x10) = uVar9;
      puVar7 = *(uint **)(lVar15 + 0x18);
      goto LAB_004914a5;
    }
    bVar11 = *(byte *)(param_1 + 0x60);
    if ((local_88 & 3) == (uint)bVar11) goto LAB_004914a5;
    if (*param_3 != 0) {
      sqlite3DbFreeNN(param_1);
    }
    pcVar13 = "attached databases must use the same text encoding as main database";
LAB_00491740:
    lVar14 = sqlite3DbStrDup(param_1,pcVar13);
    *param_3 = lVar14;
    if (bVar4) {
      uVar5 = 1;
LAB_004915d9:
      puVar2 = *(undefined8 **)(lVar15 + 8);
      *(undefined8 *)(puVar2[1] + 8) = *puVar2;
      if ((*(char *)(puVar2 + 2) != '\x02') ||
         (iVar6 = sqlite3BtreeCommitPhaseOne_part_0(puVar2,0), iVar6 == 0)) {
        sqlite3BtreeCommitPhaseTwo(puVar2,0);
      }
      if (uVar5 == 0) goto LAB_0049162f;
      goto LAB_00491610;
    }
    uVar12 = 1;
  }
  else {
LAB_00491610:
    uVar12 = uVar5;
    if ((uVar5 == 7) || (uVar5 == 0xc0a)) {
LAB_004917b1:
      sqlite3OomFault(param_1);
    }
  }
  sqlite3ResetOneSchema(param_1,param_2);
LAB_0049162f:
  *(undefined1 *)(param_1 + 0xc5) = 0;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar12;
}

