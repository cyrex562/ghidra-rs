
bool xferCompatibleIndex(long param_1,long param_2)

{
  byte bVar1;
  short sVar2;
  long lVar3;
  int iVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  bool bVar8;
  
  if (((*(short *)(param_1 + 0x5e) != *(short *)(param_2 + 0x5e)) ||
      (*(short *)(param_1 + 0x60) != *(short *)(param_2 + 0x60))) ||
     (*(char *)(param_1 + 0x62) != *(char *)(param_2 + 0x62))) {
    return false;
  }
  if (*(short *)(param_2 + 0x5e) != 0) {
    lVar7 = 0;
    do {
      sVar2 = *(short *)(*(long *)(param_2 + 8) + lVar7 * 2);
      if (sVar2 != *(short *)(*(long *)(param_1 + 8) + lVar7 * 2)) {
        return false;
      }
      if (sVar2 == -2) {
        lVar5 = (long)(int)lVar7 * 0x18;
        lVar3 = *(long *)(lVar5 + *(long *)(param_2 + 0x50) + 8);
        lVar5 = *(long *)(*(long *)(param_1 + 0x50) + lVar5 + 8);
        if ((lVar3 == 0) || (lVar5 == 0)) {
          if (lVar5 != lVar3) {
            return false;
          }
        }
        else {
          iVar4 = sqlite3ExprCompare_part_0(0);
          if (iVar4 != 0) {
            return false;
          }
        }
      }
      if (*(char *)(*(long *)(param_2 + 0x38) + lVar7) !=
          *(char *)(*(long *)(param_1 + 0x38) + lVar7)) {
        return false;
      }
      lVar3 = *(long *)(*(long *)(param_1 + 0x40) + lVar7 * 8);
      lVar5 = *(long *)(*(long *)(param_2 + 0x40) + lVar7 * 8);
      if (lVar5 != 0) {
        if (lVar3 == 0) {
          return false;
        }
        lVar6 = 0;
        do {
          bVar1 = *(byte *)(lVar5 + lVar6);
          if (bVar1 == *(byte *)(lVar3 + lVar6)) {
            if (bVar1 == 0) goto LAB_004435bf;
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(lVar3 + lVar6)]) {
            return false;
          }
          lVar6 = lVar6 + 1;
        } while( true );
      }
      if (lVar3 != 0) {
        return false;
      }
LAB_004435bf:
      lVar7 = lVar7 + 1;
    } while ((int)lVar7 < (int)(uint)*(ushort *)(param_2 + 0x5e));
  }
  lVar7 = *(long *)(param_2 + 0x48);
  lVar3 = *(long *)(param_1 + 0x48);
  if ((lVar7 == 0) || (lVar3 == 0)) {
    bVar8 = lVar3 == lVar7;
  }
  else {
    iVar4 = sqlite3ExprCompare_part_0(0,lVar7,lVar3,0xffffffff);
    bVar8 = iVar4 == 0;
  }
  return bVar8;
}

