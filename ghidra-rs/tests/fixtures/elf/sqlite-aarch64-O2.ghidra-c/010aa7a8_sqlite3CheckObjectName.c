
undefined4 sqlite3CheckObjectName(long *param_1,byte *param_2,byte *param_3,undefined8 param_4)

{
  byte bVar1;
  int iVar2;
  long lVar3;
  undefined8 *puVar4;
  char *pcVar5;
  byte *pbVar6;
  char cVar7;
  char *pcVar8;
  long lVar9;
  
  lVar9 = *param_1;
  if ((*(ulong *)(lVar9 + 0x30) & 0x10000001) == 1) {
    return 0;
  }
  if ((*(byte *)(lVar9 + 0xc6) >> 1 & 1) != 0) {
    return 0;
  }
  if (DAT_01118551 == '\0') {
    return 0;
  }
  if (*(char *)(lVar9 + 0xc5) != '\0') {
    puVar4 = *(undefined8 **)(lVar9 + 200);
    pbVar6 = (byte *)*puVar4;
    if (param_3 == (byte *)0x0) {
      if (pbVar6 == (byte *)0x0) {
LAB_010aa8fc:
        pbVar6 = (byte *)puVar4[1];
        if (pbVar6 != (byte *)0x0) {
          do {
            bVar1 = *param_2;
            if (bVar1 == *pbVar6) {
              if (bVar1 == 0) goto code_r0x010aa93c;
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar6]) break;
            param_2 = param_2 + 1;
            pbVar6 = pbVar6 + 1;
          } while( true );
        }
      }
    }
    else if (pbVar6 != (byte *)0x0) {
      do {
        bVar1 = *param_3;
        if (bVar1 == *pbVar6) {
          if (bVar1 == 0) goto LAB_010aa8fc;
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar6]) break;
        param_3 = param_3 + 1;
        pbVar6 = pbVar6 + 1;
      } while( true );
    }
    goto LAB_010aa958;
  }
  if (*(char *)((long)param_1 + 0x1e) == '\0') {
    bVar1 = *param_2;
    if (bVar1 == 0) {
      pcVar5 = "sqlite_";
      cVar7 = '\0';
    }
    else {
      if ((bVar1 & 0xdf) == 0x53) {
        bVar1 = param_2[1];
        if (bVar1 == 0) {
          pcVar5 = "qlite_";
          cVar7 = '\0';
          goto LAB_010aaa28;
        }
        if ((bVar1 & 0xdf) == 0x51) {
          bVar1 = param_2[2];
          if (bVar1 == 0) {
            pcVar5 = "lite_";
            cVar7 = '\0';
            goto LAB_010aaa28;
          }
          if ((bVar1 & 0xdf) == 0x4c) {
            bVar1 = param_2[3];
            if (bVar1 == 0) {
              pcVar5 = "ite_";
              cVar7 = '\0';
              goto LAB_010aaa28;
            }
            if ((bVar1 & 0xdf) == 0x49) {
              bVar1 = param_2[4];
              if (bVar1 == 0) {
                pcVar5 = "te_";
                cVar7 = '\0';
                goto LAB_010aaa28;
              }
              if ((bVar1 & 0xdf) == 0x54) {
                bVar1 = param_2[5];
                if (bVar1 == 0) {
                  pcVar5 = "e_";
                  cVar7 = '\0';
                  goto LAB_010aaa28;
                }
                if ((bVar1 & 0xdf) == 0x45) {
                  bVar1 = param_2[6];
                  if (bVar1 == 0) {
                    pcVar5 = "_";
                    cVar7 = '\0';
                    goto LAB_010aaa28;
                  }
                  if (bVar1 == 0x5f) goto LAB_010aaa40;
                  pcVar8 = sqlite3UpperToLower + bVar1;
                  pcVar5 = "_";
                }
                else {
                  pcVar8 = sqlite3UpperToLower + bVar1;
                  pcVar5 = "e_";
                }
              }
              else {
                pcVar8 = sqlite3UpperToLower + bVar1;
                pcVar5 = "te_";
              }
            }
            else {
              pcVar8 = sqlite3UpperToLower + bVar1;
              pcVar5 = "ite_";
            }
          }
          else {
            pcVar8 = sqlite3UpperToLower + bVar1;
            pcVar5 = "lite_";
          }
        }
        else {
          pcVar8 = sqlite3UpperToLower + bVar1;
          pcVar5 = "qlite_";
        }
      }
      else {
        pcVar8 = sqlite3UpperToLower + bVar1;
        pcVar5 = "sqlite_";
      }
      cVar7 = *pcVar8;
    }
LAB_010aaa28:
    if (cVar7 == sqlite3UpperToLower[(byte)*pcVar5]) goto LAB_010aaa40;
  }
  if (((((uint)*(ulong *)(lVar9 + 0x30) >> 0x1c & 1) == 0) || (*(long *)(lVar9 + 0x230) != 0)) ||
     (*(int *)(lVar9 + 0xdc) != 0)) {
    return 0;
  }
  if ((0 < *(int *)(lVar9 + 0x214)) && (*(long *)(lVar9 + 0x238) == 0)) {
    return 0;
  }
  pcVar5 = strrchr((char *)param_2,0x5f);
  if (pcVar5 == (char *)0x0) {
    return 0;
  }
  *pcVar5 = '\0';
  lVar3 = sqlite3FindTable(lVar9,param_2,0);
  *pcVar5 = '_';
  if (lVar3 == 0) {
    return 0;
  }
  if (*(char *)(lVar3 + 0x3f) != '\x01') {
    return 0;
  }
  iVar2 = sqlite3IsShadowTableOf(lVar9,lVar3,param_2);
  if (iVar2 == 0) {
    return 0;
  }
LAB_010aaa40:
  sqlite3ErrorMsg(param_1,"object name reserved for internal use: %s",param_2);
  return 1;
code_r0x010aa93c:
  iVar2 = sqlite3_stricmp(param_4,puVar4[2]);
  if (iVar2 == 0) {
    return 0;
  }
LAB_010aa958:
  sqlite3ErrorMsg(param_1,"");
  return 1;
}

