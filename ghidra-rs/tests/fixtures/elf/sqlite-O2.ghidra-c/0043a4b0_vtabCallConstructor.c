
int vtabCallConstructor(long param_1,undefined8 *param_2,undefined8 *param_3,code *param_4,
                       undefined8 *param_5)

{
  ushort *puVar1;
  undefined4 uVar2;
  undefined1 (*pauVar3) [16];
  int iVar4;
  long lVar5;
  long *plVar6;
  size_t sVar7;
  undefined8 uVar8;
  char *pcVar9;
  undefined8 *puVar10;
  byte *pbVar11;
  byte *pbVar12;
  long lVar13;
  uint uVar14;
  int iVar15;
  byte *pbVar16;
  uint uVar17;
  long lVar18;
  byte *__s;
  long in_FS_OFFSET;
  undefined8 uVar19;
  long local_70;
  long *local_68;
  undefined8 *local_60;
  undefined8 local_58;
  int local_50;
  long local_40;
  
  lVar5 = *(long *)(param_1 + 0x230);
  uVar2 = *(undefined4 *)(param_2 + 8);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_70 = 0;
  for (; lVar5 != 0; lVar5 = *(long *)(lVar5 + 0x10)) {
    if (*(undefined8 **)(lVar5 + 8) == param_2) {
      iVar4 = 6;
      uVar8 = sqlite3MPrintf(param_1,"vtable constructor called recursively: %s",*param_2);
      *param_5 = uVar8;
      goto LAB_0043a52d;
    }
  }
  uVar8 = param_2[9];
  lVar5 = sqlite3DbStrDup(param_1,*param_2);
  if (lVar5 != 0) {
    plVar6 = (long *)sqlite3Malloc(0x30);
    if (plVar6 != (long *)0x0) {
      *(undefined1 (*) [16])(plVar6 + 2) = (undefined1  [16])0x0;
      *(undefined1 (*) [16])(plVar6 + 4) = (undefined1  [16])0x0;
      *(undefined1 *)((long)plVar6 + 0x1d) = 1;
      lVar13 = param_2[0xc];
      *plVar6 = param_1;
      puVar10 = *(undefined8 **)(param_1 + 0x20);
      plVar6[1] = (long)param_3;
      if (lVar13 == 0) {
        puVar10 = puVar10 + -0x20000;
      }
      else {
        lVar18 = puVar10[3];
        while (lVar13 != lVar18) {
          lVar18 = puVar10[7];
          puVar10 = puVar10 + 4;
        }
      }
      *(undefined8 *)(param_2[9] + 8) = *puVar10;
      local_58 = *(undefined8 *)(param_1 + 0x230);
      uVar19 = param_3[3];
      local_50 = 0;
      *(long ***)(param_1 + 0x230) = &local_68;
      local_68 = plVar6;
      local_60 = param_2;
      iVar4 = (*param_4)(param_1,uVar19,uVar2,uVar8,plVar6 + 2,&local_70,lVar5,param_4,uVar8);
      *(undefined8 *)(param_1 + 0x230) = local_58;
      if (iVar4 == 7) {
        sqlite3OomFault(param_1);
LAB_0043a7bd:
        if (local_70 == 0) {
          uVar8 = sqlite3MPrintf(param_1,"vtable constructor failed: %s",lVar5);
          *param_5 = uVar8;
        }
        else {
          uVar8 = sqlite3MPrintf(param_1,&DAT_004b7643);
          *param_5 = uVar8;
          sqlite3_free(local_70);
        }
        sqlite3DbFreeNN(param_1,plVar6);
      }
      else {
        if (iVar4 != 0) goto LAB_0043a7bd;
        pauVar3 = (undefined1 (*) [16])plVar6[2];
        if (pauVar3 != (undefined1 (*) [16])0x0) {
          *(undefined8 *)pauVar3[1] = 0;
          *pauVar3 = (undefined1  [16])0x0;
          *(undefined8 *)plVar6[2] = *param_3;
          *(int *)(param_3 + 2) = *(int *)(param_3 + 2) + 1;
          *(undefined4 *)(plVar6 + 3) = 1;
          if (local_50 == 0) {
            iVar4 = 1;
            uVar8 = sqlite3MPrintf(param_1,"vtable constructor did not declare schema: %s",*param_2)
            ;
            *param_5 = uVar8;
            sqlite3VtabUnlock(plVar6);
          }
          else {
            plVar6[5] = param_2[10];
            param_2[10] = plVar6;
            if (0 < *(short *)((long)param_2 + 0x36)) {
              lVar13 = param_2[1];
              uVar19 = 0;
              lVar18 = 0;
              uVar8 = 0;
              do {
                puVar10 = (undefined8 *)(lVar13 + lVar18 * 0x10);
                if ((*(byte *)((long)puVar10 + 0xe) & 4) == 0) {
                  if ((0xf < *(byte *)(puVar10 + 1)) &&
                     (__s = (&sqlite3StdType)[(int)((*(byte *)(puVar10 + 1) >> 4) - 1)],
                     __s != (byte *)0x0)) goto LAB_0043a72e;
                }
                else {
                  pcVar9 = (char *)*puVar10;
                  sVar7 = strlen(pcVar9);
                  __s = (byte *)(pcVar9 + sVar7 + 1);
LAB_0043a72e:
                  sVar7 = strlen((char *)__s);
                  uVar17 = (uint)sVar7 & 0x3fffffff;
                  if ((sVar7 & 0x3fffffff) != 0) {
                    pbVar12 = __s + 6;
                    uVar14 = 0;
                    pbVar16 = __s;
                    do {
                      pcVar9 = "hidden";
                      pbVar11 = pbVar16;
                      do {
                        if ((*pcVar9 == 0) ||
                           (sqlite3UpperToLower[(byte)*pcVar9] != sqlite3UpperToLower[*pbVar11])) {
                          if (sqlite3UpperToLower[(byte)*pcVar9] != sqlite3UpperToLower[*pbVar11])
                          goto LAB_0043a79f;
                          if (uVar14 != 0) goto LAB_0043a794;
                          goto LAB_0043a850;
                        }
                        pbVar11 = pbVar11 + 1;
                        pcVar9 = pcVar9 + 1;
                      } while (pbVar11 != pbVar12);
                      if (uVar14 == 0) {
LAB_0043a850:
                        if ((*pbVar12 & 0xdf) != 0) goto LAB_0043a79f;
                        if ((int)uVar14 < (int)uVar17) {
                          iVar4 = (7 - (uint)(__s[(long)(int)uVar14 + 6] == 0)) + uVar14;
                          lVar13 = (long)iVar4;
                          iVar15 = iVar4 - (int)(__s + lVar13);
                          pbVar12 = __s + lVar13;
                          while (iVar4 <= (int)uVar17) {
                            pbVar12[(int)uVar14 - lVar13] = *pbVar12;
                            iVar4 = iVar15 + (int)(pbVar12 + 1);
                            pbVar12 = pbVar12 + 1;
                          }
                          if ((__s[(int)uVar14] == 0) && (uVar14 != 0)) {
                            __s[(long)(int)uVar14 + -1] = 0;
                          }
                          lVar13 = param_2[1];
                          uVar17 = *(uint *)(param_2 + 6);
                          uVar8 = 0x400;
                          puVar1 = (ushort *)(lVar13 + 0xe + lVar18 * 0x10);
                          *puVar1 = *puVar1 | 2;
                          uVar17 = uVar17 | 2;
                          goto LAB_0043a6f8;
                        }
                        break;
                      }
LAB_0043a794:
                      if (pbVar16[-1] == 0x20) goto LAB_0043a850;
LAB_0043a79f:
                      uVar14 = uVar14 + 1;
                      pbVar12 = pbVar12 + 1;
                      pbVar16 = pbVar16 + 1;
                    } while (uVar14 != uVar17);
                  }
                }
                uVar17 = (uint)(ushort)uVar8 | *(uint *)(param_2 + 6);
LAB_0043a6f8:
                *(uint *)(param_2 + 6) = uVar17;
                lVar18 = lVar18 + 1;
              } while ((int)lVar18 < (int)*(short *)((long)param_2 + 0x36));
              iVar4 = (int)uVar19;
            }
          }
        }
      }
      sqlite3DbFreeNN(param_1,lVar5);
      goto LAB_0043a52d;
    }
    sqlite3OomFault(param_1);
    sqlite3DbFreeNN();
  }
  iVar4 = 7;
LAB_0043a52d:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4;
}

