
void sqlite3ColumnsFromExprList_isra_0
               (long param_1,int *param_2,undefined2 *param_3,undefined8 *param_4)

{
  short sVar1;
  undefined8 *puVar2;
  bool bVar3;
  code *pcVar4;
  byte bVar5;
  int iVar6;
  int iVar7;
  long *plVar8;
  byte *pbVar9;
  long lVar10;
  size_t sVar11;
  long *plVar12;
  uint uVar13;
  byte *pbVar14;
  char *pcVar15;
  uint uVar16;
  byte *pbVar17;
  char cVar18;
  long in_FS_OFFSET;
  undefined8 local_c0;
  long *local_b8;
  int *local_a8;
  undefined8 *local_a0;
  int local_98;
  uint local_5c;
  undefined8 local_58;
  undefined8 *local_50;
  undefined8 local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_58 = 0;
  if (param_2 == (int *)0x0) {
    *param_3 = 0;
    *param_4 = 0;
    sqlite3_free(0);
    if (*(char *)(param_1 + 99) == '\0') goto LAB_0044f69c;
  }
  else {
    iVar7 = *param_2;
    plVar8 = (long *)sqlite3DbMallocZero(param_1,(long)iVar7 << 4);
    iVar6 = 0x7fff;
    if (iVar7 < 0x8000) {
      iVar6 = iVar7;
    }
    *param_3 = (short)iVar6;
    *param_4 = plVar8;
    if (iVar7 < 1) {
      sqlite3_free(0);
      if (*(char *)(param_1 + 99) == '\0') goto LAB_0044f69c;
    }
    else {
      local_98 = 1;
      local_a8 = param_2 + 2;
      local_c0 = 0;
      local_a0 = (undefined8 *)0x0;
      local_b8 = plVar8;
      do {
        iVar7 = local_98 + -1;
        if (*(char *)(param_1 + 99) != '\0') break;
        pbVar9 = *(byte **)(local_a8 + 2);
        if ((pbVar9 != (byte *)0x0) &&
           ((*(byte *)((long)param_2 + (long)(local_98 + -1) * 0x18 + 0x19) & 3) == 0)) {
LAB_0044f41f:
          pbVar14 = &DAT_004b70b4;
          pbVar17 = pbVar9;
          do {
            bVar5 = *pbVar17;
            if (bVar5 == *pbVar14) {
              if (bVar5 == 0) goto LAB_0044f463;
            }
            else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar14]) {
              pcVar15 = "false";
              pbVar17 = pbVar9;
              goto LAB_0044f6f1;
            }
            pbVar17 = pbVar17 + 1;
            pbVar14 = pbVar14 + 1;
          } while( true );
        }
        pcVar15 = *(char **)local_a8;
        while( true ) {
          if (pcVar15 == (char *)0x0) goto LAB_0044f769;
          if ((*(uint *)(pcVar15 + 4) & 0x41000) == 0) break;
          if ((*(uint *)(pcVar15 + 4) & 0x40000) == 0) {
            pcVar15 = *(char **)(pcVar15 + 0x10);
          }
          else {
            pcVar15 = *(char **)(*(long *)(pcVar15 + 0x20) + 8);
          }
        }
        while (cVar18 = *pcVar15, cVar18 == -0x74) {
          pcVar15 = *(char **)(pcVar15 + 0x18);
          if (pcVar15 == (char *)0x0) {
LAB_0044f769:
                    /* WARNING: Does not return */
            pcVar4 = (code *)invalidInstructionException();
            (*pcVar4)();
          }
        }
        if (cVar18 == -0x5a) {
          if (((pcVar15[7] & 3U) == 0) && (lVar10 = *(long *)(pcVar15 + 0x40), lVar10 != 0)) {
            sVar1 = *(short *)(pcVar15 + 0x30);
            if ((sVar1 < 0) && (sVar1 = *(short *)(lVar10 + 0x34), sVar1 < 0)) {
              pbVar9 = (byte *)0x4b7611;
              goto LAB_0044f41f;
            }
            pbVar9 = *(byte **)((long)sVar1 * 0x10 + *(long *)(lVar10 + 8));
          }
        }
        else if (cVar18 == ';') {
          pbVar9 = *(byte **)(pcVar15 + 8);
        }
        if (pbVar9 != (byte *)0x0) goto LAB_0044f41f;
LAB_0044f463:
        pbVar9 = (byte *)sqlite3MPrintf(param_1,"column%d");
LAB_0044f487:
        local_5c = 0;
joined_r0x0044f4a3:
        if (pbVar9 != (byte *)0x0) {
LAB_0044f4d1:
          local_50 = local_a0;
          local_48 = local_c0;
          lVar10 = findElementWithHash(&local_58,pbVar9,0);
          if (*(long *)(lVar10 + 0x10) == 0) {
            *local_b8 = (long)pbVar9;
            bVar5 = *pbVar9;
            cVar18 = '\0';
            if (bVar5 != 0) {
              cVar18 = '\0';
              pbVar17 = pbVar9;
              do {
                pbVar17 = pbVar17 + 1;
                cVar18 = cVar18 + sqlite3UpperToLower[bVar5];
                bVar5 = *pbVar17;
              } while (bVar5 != 0);
            }
            *(char *)((long)local_b8 + 0xb) = cVar18;
            plVar12 = (long *)sqlite3HashInsert(&local_58,pbVar9,local_b8);
            local_a0 = local_50;
            local_c0 = local_48;
            if (plVar12 == local_b8) {
              sqlite3OomFault(param_1);
            }
            goto LAB_0044f646;
          }
          sVar11 = strlen((char *)pbVar9);
          uVar16 = (uint)sVar11 & 0x3fffffff;
          if ((sVar11 & 0x3fffffff) != 0) {
            iVar7 = uVar16 - 1;
            lVar10 = (long)iVar7;
            while (iVar7 != 0) {
              bVar5 = pbVar9[lVar10];
              if ((sqlite3CtypeMap[bVar5] & 4) == 0) {
                uVar13 = (uint)lVar10;
                goto LAB_0044f5bb;
              }
              lVar10 = lVar10 + -1;
              iVar7 = (int)lVar10;
            }
            uVar13 = 0;
            bVar5 = *pbVar9;
LAB_0044f5bb:
            if (bVar5 == 0x3a) {
              uVar16 = uVar13;
            }
          }
          uVar13 = local_5c + 1;
          local_5c = uVar13;
          pbVar9 = (byte *)sqlite3MPrintf(param_1,"%.*z:%u",uVar16,pbVar9,uVar13);
          if ((3 < uVar13) && (iVar7 = sqlite3_initialize(), iVar7 == 0)) goto code_r0x0044f544;
          goto joined_r0x0044f4a3;
        }
LAB_0044f561:
        *local_b8 = 0;
        *(undefined1 *)((long)local_b8 + 0xb) = 0;
LAB_0044f646:
        local_b8 = local_b8 + 2;
        local_a8 = local_a8 + 6;
        bVar3 = local_98 < iVar6;
        iVar7 = local_98;
        local_98 = local_98 + 1;
      } while (bVar3);
      sqlite3_free(local_c0);
      while (local_a0 != (undefined8 *)0x0) {
        puVar2 = (undefined8 *)*local_a0;
        sqlite3_free(local_a0);
        local_a0 = puVar2;
      }
      if (*(char *)(param_1 + 99) == '\0') goto LAB_0044f69c;
      if (iVar7 != 0) {
        plVar12 = plVar8;
        do {
          if (*plVar12 != 0) {
            sqlite3DbFreeNN(param_1);
          }
          plVar12 = plVar12 + 2;
        } while (plVar12 != plVar8 + (long)iVar7 * 2);
      }
    }
    if (plVar8 != (long *)0x0) {
      sqlite3DbFreeNN(param_1,plVar8);
    }
  }
  *param_4 = 0;
  *param_3 = 0;
LAB_0044f69c:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
LAB_0044f6f1:
  bVar5 = *pbVar17;
  if (bVar5 == *pcVar15) {
    if (bVar5 == 0) goto LAB_0044f463;
  }
  else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[(byte)*pcVar15]) {
    pbVar9 = (byte *)sqlite3DbStrDup(param_1,pbVar9);
    goto LAB_0044f487;
  }
  pbVar17 = pbVar17 + 1;
  pcVar15 = pcVar15 + 1;
  goto LAB_0044f6f1;
code_r0x0044f544:
  sqlite3_randomness_part_0(4,&local_5c);
  if (pbVar9 == (byte *)0x0) goto LAB_0044f561;
  goto LAB_0044f4d1;
}

