
bool xferCompatibleIndex(long param_1,long param_2)

{
  short sVar1;
  int iVar2;
  byte *pbVar3;
  byte *pbVar4;
  uint uVar5;
  ulong uVar6;
  
  if (((*(short *)(param_1 + 0x5e) != *(short *)(param_2 + 0x5e)) ||
      (*(short *)(param_1 + 0x60) != *(short *)(param_2 + 0x60))) ||
     (*(char *)(param_1 + 0x62) != *(char *)(param_2 + 0x62))) {
    return false;
  }
  if (*(short *)(param_1 + 0x5e) != 0) {
    uVar6 = 0;
    do {
      sVar1 = *(short *)(*(long *)(param_2 + 8) + uVar6 * 2);
      if (((sVar1 != *(short *)(*(long *)(param_1 + 8) + uVar6 * 2)) ||
          ((sVar1 == -2 &&
           (iVar2 = sqlite3ExprCompare(0,*(undefined8 *)
                                          (*(long *)(param_2 + 0x50) + uVar6 * 0x18 + 8),
                                       *(undefined8 *)(*(long *)(param_1 + 0x50) + uVar6 * 0x18 + 8)
                                       ,0xffffffff), iVar2 != 0)))) ||
         (*(char *)(*(long *)(param_2 + 0x38) + uVar6) !=
          *(char *)(*(long *)(param_1 + 0x38) + uVar6))) {
        return false;
      }
      pbVar4 = *(byte **)(*(long *)(param_2 + 0x40) + uVar6 * 8);
      pbVar3 = *(byte **)(*(long *)(param_1 + 0x40) + uVar6 * 8);
      if (pbVar4 != (byte *)0x0) {
        if (pbVar3 == (byte *)0x0) {
          return false;
        }
        do {
          uVar5 = (uint)*pbVar4;
          if (uVar5 == *pbVar3) {
            if (uVar5 == 0) goto LAB_010e35b8;
          }
          else if (sqlite3UpperToLower[uVar5] != sqlite3UpperToLower[(uint)*pbVar3]) {
            return false;
          }
          pbVar4 = pbVar4 + 1;
          pbVar3 = pbVar3 + 1;
        } while( true );
      }
      if (pbVar3 != (byte *)0x0) {
        return false;
      }
LAB_010e35b8:
      uVar6 = uVar6 + 1;
    } while (uVar6 < *(ushort *)(param_2 + 0x5e));
  }
  iVar2 = sqlite3ExprCompare(0,*(undefined8 *)(param_2 + 0x48),*(undefined8 *)(param_1 + 0x48),
                             0xffffffff);
  return iVar2 == 0;
}

