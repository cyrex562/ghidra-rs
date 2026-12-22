
void sqlite3DropTrigger(long *param_1,long param_2,int param_3)

{
  byte bVar1;
  uint uVar2;
  long lVar3;
  byte *pbVar4;
  undefined8 uVar5;
  int iVar6;
  long lVar7;
  byte *pbVar8;
  byte *pbVar9;
  long *plVar10;
  uint uVar11;
  uint uVar12;
  
  lVar3 = *param_1;
  if ((*(char *)(lVar3 + 99) == '\0') && (iVar6 = sqlite3ReadSchema(), iVar6 == 0)) {
    uVar2 = *(uint *)(lVar3 + 0x28);
    pbVar4 = *(byte **)(param_2 + 0x10);
    if (0 < (int)uVar2) {
      uVar5 = *(undefined8 *)(param_2 + 0x18);
      uVar12 = 0;
      do {
        uVar11 = uVar12 ^ 1;
        if (1 < (int)uVar12) {
          uVar11 = uVar12;
        }
        plVar10 = (long *)((long)(int)uVar11 * 0x20 + *(long *)(lVar3 + 0x20));
        if (pbVar4 != (byte *)0x0) {
          lVar7 = 0;
          do {
            bVar1 = *(byte *)(*plVar10 + lVar7);
            if (bVar1 == pbVar4[lVar7]) {
              if (bVar1 == 0) break;
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[pbVar4[lVar7]]) {
              if (uVar11 != 0) goto LAB_004a7182;
              pbVar8 = &DAT_004b709e;
              pbVar9 = pbVar4;
              goto LAB_004a71f3;
            }
            lVar7 = lVar7 + 1;
          } while( true );
        }
LAB_004a7161:
        lVar7 = findElementWithHash(plVar10[3] + 0x38,uVar5,0);
        if (*(long *)(lVar7 + 0x10) != 0) {
          sqlite3DropTriggerPtr(param_1);
          goto LAB_004a70a0;
        }
LAB_004a7182:
        uVar12 = uVar12 + 1;
      } while (uVar2 != uVar12);
    }
    if (param_3 == 0) {
      sqlite3ErrorMsg(param_1,"no such trigger: %S",param_2 + 8);
    }
    else {
      sqlite3CodeVerifyNamedSchema(param_1,pbVar4);
    }
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
  }
LAB_004a70a0:
  sqlite3SrcListDelete(lVar3,param_2);
  return;
LAB_004a71f3:
  bVar1 = *pbVar8;
  if (bVar1 == *pbVar9) {
    if (bVar1 == 0) goto LAB_004a7161;
  }
  else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar9]) goto LAB_004a7182;
  pbVar8 = pbVar8 + 1;
  pbVar9 = pbVar9 + 1;
  goto LAB_004a71f3;
}

