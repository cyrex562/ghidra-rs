
undefined8 isAlterableTable(long *param_1,undefined8 *param_2)

{
  byte bVar1;
  byte *pbVar2;
  long lVar3;
  char *pcVar4;
  char cVar5;
  char *pcVar6;
  
  pbVar2 = (byte *)*param_2;
  if (pbVar2 != (byte *)0x0) {
    bVar1 = *pbVar2;
    if (bVar1 == 0) {
      cVar5 = '\0';
      pcVar4 = "sqlite_";
    }
    else {
      if ((bVar1 & 0xdf) == 0x53) {
        bVar1 = pbVar2[1];
        if (bVar1 == 0) {
          cVar5 = '\0';
          pcVar4 = "qlite_";
          goto LAB_010e8758;
        }
        if ((bVar1 & 0xdf) == 0x51) {
          bVar1 = pbVar2[2];
          if (bVar1 == 0) {
            cVar5 = '\0';
            pcVar4 = "lite_";
            goto LAB_010e8758;
          }
          if ((bVar1 & 0xdf) == 0x4c) {
            bVar1 = pbVar2[3];
            if (bVar1 == 0) {
              cVar5 = '\0';
              pcVar4 = "ite_";
              goto LAB_010e8758;
            }
            if ((bVar1 & 0xdf) == 0x49) {
              bVar1 = pbVar2[4];
              if (bVar1 == 0) {
                cVar5 = '\0';
                pcVar4 = "te_";
                goto LAB_010e8758;
              }
              if ((bVar1 & 0xdf) == 0x54) {
                bVar1 = pbVar2[5];
                if (bVar1 == 0) {
                  cVar5 = '\0';
                  pcVar4 = "e_";
                  goto LAB_010e8758;
                }
                if ((bVar1 & 0xdf) == 0x45) {
                  bVar1 = pbVar2[6];
                  if (bVar1 == 0) {
                    cVar5 = '\0';
                    pcVar4 = "_";
                    goto LAB_010e8758;
                  }
                  if (bVar1 == 0x5f) goto LAB_010e87ac;
                  pcVar6 = sqlite3UpperToLower + bVar1;
                  pcVar4 = "_";
                }
                else {
                  pcVar6 = sqlite3UpperToLower + bVar1;
                  pcVar4 = "e_";
                }
              }
              else {
                pcVar6 = sqlite3UpperToLower + bVar1;
                pcVar4 = "te_";
              }
            }
            else {
              pcVar6 = sqlite3UpperToLower + bVar1;
              pcVar4 = "ite_";
            }
          }
          else {
            pcVar6 = sqlite3UpperToLower + bVar1;
            pcVar4 = "lite_";
          }
        }
        else {
          pcVar6 = sqlite3UpperToLower + bVar1;
          pcVar4 = "qlite_";
        }
      }
      else {
        pcVar6 = sqlite3UpperToLower + bVar1;
        pcVar4 = "sqlite_";
      }
      cVar5 = *pcVar6;
    }
LAB_010e8758:
    if (cVar5 == sqlite3UpperToLower[(byte)*pcVar4]) goto LAB_010e87ac;
  }
  if (((*(uint *)(param_2 + 6) >> 0xf & 1) == 0) &&
     (((((*(uint *)(param_2 + 6) >> 0xc & 1) == 0 ||
        (lVar3 = *param_1, (*(byte *)(lVar3 + 0x33) >> 4 & 1) == 0)) ||
       (*(long *)(lVar3 + 0x230) != 0)) ||
      ((*(int *)(lVar3 + 0xdc) != 0 ||
       ((0 < *(int *)(lVar3 + 0x214) && (*(long *)(lVar3 + 0x238) == 0)))))))) {
    return 0;
  }
LAB_010e87ac:
  sqlite3ErrorMsg(param_1,"table %s may not be altered");
  return 1;
}

