
void attachFunc(long *param_1,undefined8 param_2,long *param_3)

{
  byte bVar1;
  uint uVar2;
  long *plVar3;
  undefined8 *puVar4;
  long lVar5;
  ushort uVar6;
  int iVar7;
  char *pcVar8;
  byte *pbVar9;
  undefined8 *puVar10;
  undefined8 uVar11;
  long lVar12;
  byte *pbVar13;
  long lVar14;
  long *plVar15;
  byte *pbVar16;
  long lVar17;
  int iVar18;
  long *plVar19;
  undefined1 (*pauVar20) [16];
  long in_FS_OFFSET;
  uint local_64;
  long local_60;
  undefined8 local_58;
  long local_50;
  undefined8 local_48;
  long local_40;
  
  lVar12 = *param_3;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_60 = 0;
  local_58 = 0;
  plVar3 = *(long **)(*param_1 + 0x28);
  local_50 = 0;
  if (lVar12 == 0) {
    lVar12 = param_3[1];
    if (lVar12 == 0) {
      pcVar8 = "";
    }
    else {
      uVar6 = *(ushort *)(lVar12 + 8);
      if (((~uVar6 & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
LAB_004b615c:
        pbVar9 = *(byte **)(lVar12 + 0x10);
        pcVar8 = "";
      }
      else {
LAB_004b5e26:
        if ((uVar6 & 1) != 0) goto LAB_004b5eb8;
        pcVar8 = "";
        pbVar9 = (byte *)valueToText(lVar12,1);
      }
LAB_004b5a3f:
      if (pbVar9 != (byte *)0x0) goto LAB_004b5a48;
    }
LAB_004b5e4c:
    pbVar9 = (byte *)0x4b866d;
  }
  else {
    if (((~*(ushort *)(lVar12 + 8) & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
      pcVar8 = *(char **)(lVar12 + 0x10);
LAB_004b59fc:
      lVar12 = param_3[1];
      if (lVar12 == 0) {
        pbVar9 = (byte *)0x4b866d;
        if (pcVar8 != (char *)0x0) goto LAB_004b5a48;
      }
      else {
        if (((~*(ushort *)(lVar12 + 8) & 0x202) == 0) && (*(char *)(lVar12 + 10) == '\x01')) {
          pbVar9 = *(byte **)(lVar12 + 0x10);
LAB_004b5a31:
          if (pcVar8 == (char *)0x0) {
            pcVar8 = "";
          }
          goto LAB_004b5a3f;
        }
        if ((*(ushort *)(lVar12 + 8) & 1) == 0) goto LAB_004b5a24;
        if (pcVar8 != (char *)0x0) goto LAB_004b5e4c;
      }
    }
    else {
      if ((*(ushort *)(lVar12 + 8) & 1) == 0) {
        pcVar8 = (char *)valueToText(lVar12,1);
        goto LAB_004b59fc;
      }
      lVar12 = param_3[1];
      if (lVar12 != 0) {
        uVar6 = *(ushort *)(lVar12 + 8);
        if ((~uVar6 & 0x202) != 0) goto LAB_004b5e26;
        if (*(char *)(lVar12 + 10) == '\x01') goto LAB_004b615c;
        pcVar8 = (char *)0x0;
        if ((uVar6 & 1) != 0) goto LAB_004b5eb8;
LAB_004b5a24:
        pbVar9 = (byte *)valueToText(lVar12,1);
        goto LAB_004b5a31;
      }
    }
LAB_004b5eb8:
    pcVar8 = "";
    pbVar9 = (byte *)0x4b866d;
  }
LAB_004b5a48:
  if ((*(byte *)((long)plVar3 + 0xc6) & 4) != 0) {
    iVar7 = sqlite3_initialize();
    lVar12 = vfsList;
    if (iVar7 == 0) {
      for (; lVar12 != 0; lVar12 = *(long *)(lVar12 + 0x10)) {
        iVar7 = strcmp("memdb",*(char **)(lVar12 + 0x18));
        if (iVar7 == 0) {
          pauVar20 = (undefined1 (*) [16])((ulong)*(byte *)((long)plVar3 + 0xc4) * 0x20 + plVar3[4])
          ;
          if (*(long *)(*pauVar20 + 8) != 0) {
            sqlite3BtreeClose_isra_0();
          }
          *(undefined8 *)(*pauVar20 + 8) = 0;
          *(undefined8 *)(pauVar20[1] + 8) = 0;
          iVar7 = sqlite3BtreeOpen(lVar12,&DAT_004bb644,plVar3,*pauVar20 + 8,0,0x100);
          *(undefined1 *)((long)plVar3 + 0x6b) = 0;
          if (iVar7 == 0x13) {
            local_50 = sqlite3MPrintf(plVar3,"database is already attached");
            pauVar20[1][0] = 3;
            goto LAB_004b626c;
          }
          if (iVar7 == 0) {
            lVar12 = 0;
            goto LAB_004b5eca;
          }
          pauVar20[1][0] = 3;
          goto LAB_004b5d3b;
        }
      }
    }
    goto LAB_004b5b20;
  }
  iVar7 = (int)plVar3[5];
  if (*(int *)((long)plVar3 + 0xa4) + 1 < iVar7) {
    local_50 = sqlite3MPrintf(plVar3,"too many attached databases - max %d");
joined_r0x004b5fc9:
    if (local_50 != 0) {
      *(undefined4 *)((long)param_1 + 0x24) = 1;
      sqlite3VdbeMemSetStr(*param_1,local_50,0xffffffffffffffff,1,0xffffffffffffffff);
      if (local_50 != 0) {
        sqlite3DbFreeNN(plVar3);
      }
    }
    goto LAB_004b5b20;
  }
  plVar15 = (long *)plVar3[4];
  iVar18 = 0;
  plVar19 = plVar15;
  if (0 < iVar7) {
LAB_004b5a90:
    lVar12 = 0;
    do {
      bVar1 = *(byte *)(*plVar19 + lVar12);
      if (bVar1 == pbVar9[lVar12]) {
        if (bVar1 == 0) goto LAB_004b5ac2;
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[pbVar9[lVar12]]) goto LAB_004b5b60;
      lVar12 = lVar12 + 1;
    } while( true );
  }
LAB_004b5b7a:
  if (plVar15 == plVar3 + 0x52) {
    puVar10 = (undefined8 *)sqlite3DbMallocRawNN(plVar3,0x60);
    if (puVar10 == (undefined8 *)0x0) goto LAB_004b5b20;
    puVar4 = (undefined8 *)plVar3[4];
    uVar11 = puVar4[1];
    *puVar10 = *puVar4;
    puVar10[1] = uVar11;
    uVar11 = puVar4[3];
    puVar10[2] = puVar4[2];
    puVar10[3] = uVar11;
    uVar11 = puVar4[5];
    puVar10[4] = puVar4[4];
    puVar10[5] = uVar11;
    uVar11 = puVar4[7];
    puVar10[6] = puVar4[6];
    puVar10[7] = uVar11;
  }
  else {
    puVar10 = (undefined8 *)sqlite3DbRealloc(plVar3,plVar15,(long)(iVar7 + 1) << 5);
    if (puVar10 == (undefined8 *)0x0) goto LAB_004b5b20;
  }
  plVar3[4] = (long)puVar10;
  pauVar20 = (undefined1 (*) [16])(puVar10 + (long)(int)plVar3[5] * 4);
  *pauVar20 = (undefined1  [16])0x0;
  pauVar20[1] = (undefined1  [16])0x0;
  local_64 = *(uint *)((long)plVar3 + 0x4c);
  iVar7 = sqlite3ParseUri_constprop_0
                    (*(undefined8 *)(*plVar3 + 0x18),pcVar8,&local_64,&local_48,&local_60,&local_58)
  ;
  lVar12 = local_60;
  if (iVar7 != 0) {
    if (iVar7 == 7) {
      sqlite3OomFault(plVar3);
    }
    uVar11 = local_58;
    *(undefined4 *)((long)param_1 + 0x24) = 1;
    sqlite3VdbeMemSetStr(*param_1,local_58,0xffffffffffffffff,1,0xffffffffffffffff);
    sqlite3_free(uVar11);
    goto LAB_004b5b20;
  }
  iVar7 = sqlite3BtreeOpen(local_48,local_60,plVar3,*pauVar20 + 8,0,local_64 | 0x100);
  *(int *)(plVar3 + 5) = (int)plVar3[5] + 1;
  uVar11 = sqlite3DbStrDup(plVar3,pbVar9);
  *(undefined8 *)*pauVar20 = uVar11;
  *(undefined1 *)((long)plVar3 + 0x6b) = 0;
  if (iVar7 == 0x13) {
    local_50 = sqlite3MPrintf(plVar3,"database is already attached");
    pauVar20[1][0] = 3;
    if (lVar12 != 0) {
      iVar18 = 1;
      goto LAB_004b6094;
    }
LAB_004b626c:
    iVar7 = 1;
  }
  else if (iVar7 == 0) {
LAB_004b5eca:
    iVar7 = 7;
    lVar14 = sqlite3SchemaGet(plVar3,*(undefined8 *)(*pauVar20 + 8));
    *(long *)(pauVar20[1] + 8) = lVar14;
    if (((lVar14 != 0) && (iVar7 = 0, *(char *)(lVar14 + 0x70) != '\0')) &&
       (*(char *)(lVar14 + 0x71) != (char)plVar3[0xc])) {
      iVar7 = 1;
      local_50 = sqlite3MPrintf(plVar3,
                                "attached databases must use the same text encoding as main database"
                               );
    }
    plVar15 = (long *)(*(long **)(*pauVar20 + 8))[1];
    lVar14 = **(long **)(*pauVar20 + 8);
    lVar17 = *plVar15;
    plVar15[1] = lVar14;
    if (*(char *)(lVar17 + 0x10) == '\0') {
      if ((*(long *)(lVar17 + 0x120) == 0) ||
         (*(char *)(*(long *)(lVar17 + 0x120) + 0x3f) != '\x02')) {
        *(undefined1 *)(lVar17 + 8) = *(undefined1 *)((long)plVar3 + 0x65);
        plVar15 = (long *)(*(long **)(*pauVar20 + 8))[1];
        lVar14 = **(long **)(*pauVar20 + 8);
        lVar17 = *plVar15;
        puVar10 = *(undefined8 **)(plVar3[4] + 8);
        if (puVar10 != (undefined8 *)0x0) goto LAB_004b5f4d;
        iVar18 = 0;
      }
      else {
        puVar10 = *(undefined8 **)(plVar3[4] + 8);
        if (puVar10 == (undefined8 *)0x0) {
          iVar18 = 0;
        }
        else {
LAB_004b5f4d:
          lVar5 = puVar10[1];
          *(undefined8 *)(lVar5 + 8) = *puVar10;
          iVar18 = (int)(*(ushort *)(lVar5 + 0x28) & 0xc) >> 2;
        }
      }
      uVar6 = (ushort)(iVar18 << 2);
    }
    else {
      puVar10 = *(undefined8 **)(plVar3[4] + 8);
      if (puVar10 != (undefined8 *)0x0) goto LAB_004b5f4d;
      uVar6 = 0;
    }
    uVar2 = *(uint *)(plVar3 + 6);
    plVar15[1] = lVar14;
    *(ushort *)(plVar15 + 5) = uVar6 | *(ushort *)(plVar15 + 5) & 0xfff3;
    sqlite3PagerSetFlags(lVar17,uVar2 & 0x38 | 3);
    pauVar20[1][0] = 3;
    if (iVar7 != 0) goto joined_r0x004b61fe;
    if (*(long *)*pauVar20 == 0) {
      iVar7 = 7;
      iVar18 = 7;
      if (lVar12 == 0) goto LAB_004b5d3b;
      goto LAB_004b6094;
    }
    iVar18 = iVar7;
    if (lVar12 != 0) goto LAB_004b6094;
LAB_004b60c2:
    if (0 < (int)plVar3[5]) {
      lVar12 = plVar3[4];
      lVar14 = (long)(int)plVar3[5] * 0x20 + lVar12;
      do {
        puVar10 = *(undefined8 **)(lVar12 + 8);
        if (puVar10 != (undefined8 *)0x0) {
          *(undefined8 *)(puVar10[1] + 8) = *puVar10;
        }
        lVar12 = lVar12 + 0x20;
      } while (lVar12 != lVar14);
    }
    *(uint *)((long)plVar3 + 0x2c) = *(uint *)((long)plVar3 + 0x2c) & 0xffffffef;
    *(undefined1 *)((long)plVar3 + 0xc4) = 0;
    if (((*(byte *)((long)plVar3 + 0xc6) & 4) != 0) ||
       (iVar7 = sqlite3Init(plVar3,&local_50), iVar7 == 0)) goto LAB_004b5b20;
  }
  else {
    pauVar20[1][0] = 3;
joined_r0x004b61fe:
    iVar18 = iVar7;
    if (lVar12 != 0) {
LAB_004b6094:
      for (; ((iVar7 = iVar18, *(char *)(lVar12 + -1) != '\0' || (*(char *)(lVar12 + -2) != '\0'))
             || ((*(char *)(lVar12 + -3) != '\0' || (*(char *)(lVar12 + -4) != '\0'))));
          lVar12 = lVar12 + -1) {
        iVar18 = iVar7;
      }
      sqlite3_free(lVar12 + -4);
      if (iVar7 == 0) goto LAB_004b60c2;
    }
  }
LAB_004b5d3b:
  if ((*(byte *)((long)plVar3 + 0xc6) & 4) == 0) {
    iVar18 = (int)plVar3[5] + -1;
    lVar12 = (long)iVar18 * 0x20;
    if (*(long *)(plVar3[4] + 8 + lVar12) != 0) {
      sqlite3BtreeClose_isra_0();
      lVar12 = lVar12 + plVar3[4];
      *(undefined8 *)(lVar12 + 8) = 0;
      *(undefined8 *)(lVar12 + 0x18) = 0;
    }
    sqlite3ResetAllSchemasOfConnection(plVar3);
    *(int *)(plVar3 + 5) = iVar18;
    if ((iVar7 == 7) || (iVar7 == 0xc0a)) {
      sqlite3OomFault(plVar3);
      if (local_50 != 0) {
        sqlite3DbFreeNN();
      }
      local_50 = sqlite3MPrintf(plVar3,"out of memory");
      goto joined_r0x004b6239;
    }
    if (local_50 == 0) {
      local_50 = sqlite3MPrintf(plVar3,"unable to open database: %s",pcVar8);
      goto joined_r0x004b6239;
    }
    *(undefined4 *)((long)param_1 + 0x24) = 1;
    sqlite3VdbeMemSetStr(*param_1,local_50,0xffffffffffffffff,1,0xffffffffffffffff);
joined_r0x004b6012:
    if (local_50 != 0) {
      sqlite3DbFreeNN(plVar3);
    }
  }
  else {
joined_r0x004b6239:
    if (local_50 != 0) {
      *(undefined4 *)((long)param_1 + 0x24) = 1;
      sqlite3VdbeMemSetStr(*param_1,local_50,0xffffffffffffffff,1,0xffffffffffffffff);
      goto joined_r0x004b6012;
    }
  }
  sqlite3_result_error_code(param_1,iVar7);
LAB_004b5b20:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
LAB_004b5b60:
  if (iVar18 == 0) {
    pbVar13 = &DAT_004b709e;
    pbVar16 = pbVar9;
    do {
      bVar1 = *pbVar13;
      if (bVar1 == *pbVar16) {
        if (bVar1 == 0) goto LAB_004b5ac2;
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar16]) break;
      pbVar13 = pbVar13 + 1;
      pbVar16 = pbVar16 + 1;
    } while( true );
  }
  iVar18 = iVar18 + 1;
  plVar19 = plVar19 + 4;
  if (iVar7 == iVar18) goto LAB_004b5b7a;
  goto LAB_004b5a90;
LAB_004b5ac2:
  local_50 = sqlite3MPrintf(plVar3,"database %s is already in use",pbVar9);
  goto joined_r0x004b5fc9;
}

