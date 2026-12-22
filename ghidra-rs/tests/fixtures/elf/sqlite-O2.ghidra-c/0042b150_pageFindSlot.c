
long pageFindSlot(long param_1,int param_2,undefined4 *param_3)

{
  undefined1 *puVar1;
  char *pcVar2;
  byte *pbVar3;
  int iVar4;
  long lVar5;
  uint uVar6;
  undefined8 uVar7;
  uint uVar8;
  uint uVar9;
  long lVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  
  lVar5 = *(long *)(param_1 + 0x50);
  uVar9 = *(byte *)(param_1 + 9) + 1;
  iVar4 = *(int *)(*(long *)(param_1 + 0x48) + 0x38);
  iVar12 = iVar4 - param_2;
  uVar11 = (uint)CONCAT11(*(undefined1 *)(lVar5 + (int)uVar9),
                          *(undefined1 *)(lVar5 + 1 + (long)(int)uVar9));
  do {
    if (iVar12 < (int)uVar11) {
      if (iVar4 + -3 <= (int)uVar11) {
        uVar7 = 0x10679;
LAB_0042b271:
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar7,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        *param_3 = 0xb;
      }
      return 0;
    }
    lVar10 = (long)(int)uVar11;
    puVar1 = (undefined1 *)(lVar5 + 2 + lVar10);
    pcVar2 = (char *)(lVar5 + 3 + lVar10);
    uVar8 = (uint)CONCAT11(*puVar1,*pcVar2);
    iVar13 = uVar8 - param_2;
    if (-1 < iVar13) {
      if (iVar13 < 4) {
        pbVar3 = (byte *)(lVar5 + 7 + (ulong)*(byte *)(param_1 + 9));
        if (0x39 < *pbVar3) {
          return 0;
        }
        *(undefined2 *)(lVar5 + (int)uVar9) = *(undefined2 *)(lVar5 + lVar10);
        *pbVar3 = *pbVar3 + (char)iVar13;
      }
      else {
        if (iVar12 < (int)(uVar11 + iVar13)) {
          uVar7 = 0x10664;
          goto LAB_0042b271;
        }
        *puVar1 = (char)((uint)iVar13 >> 8);
        *pcVar2 = (char)iVar13;
      }
      return lVar5 + (int)(uVar11 + iVar13);
    }
    uVar6 = (uint)CONCAT11(*(undefined1 *)(lVar5 + lVar10),*(undefined1 *)(lVar5 + 1 + lVar10));
    if (uVar6 <= uVar8 + uVar11) {
      if (uVar6 == 0) {
        return 0;
      }
      uVar7 = 0x10672;
      goto LAB_0042b271;
    }
    uVar9 = uVar11;
    uVar11 = uVar6;
  } while( true );
}

