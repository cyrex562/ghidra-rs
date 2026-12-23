
undefined8 FUN_140020490(longlong param_1)

{
  int *piVar1;
  longlong lVar2;
  longlong lVar3;
  int iVar4;
  longlong lVar5;
  bool bVar6;
  
  lVar3 = DAT_14011ea90;
  lVar2 = *(longlong *)(param_1 + 8);
  if ((*(longlong *)(lVar2 + 0x40) != 0) && (0 < (longlong)(int)DAT_14011ea88)) {
    lVar5 = 0;
    do {
      if (*(longlong *)(DAT_14011ea90 + lVar5 * 8) == lVar2) {
        if (*(int *)(lVar2 + 0x38) == 1) {
          DAT_14011ea88 = DAT_14011ea88 - 1;
          bVar6 = DAT_14011ea88 == 0;
          *(undefined8 *)(DAT_14011ea90 + lVar5 * 8) =
               *(undefined8 *)(DAT_14011ea90 + (ulonglong)DAT_14011ea88 * 8);
          if (bVar6) {
            if (DAT_14011ca28 != 0) {
              iVar4 = (*DAT_14011ca60)(lVar3);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(lVar3);
            DAT_14011ea90 = 0;
          }
        }
        break;
      }
      lVar5 = lVar5 + 1;
    } while ((int)DAT_14011ea88 != lVar5);
  }
  piVar1 = (int *)(lVar2 + 0x38);
  iVar4 = *piVar1;
  *piVar1 = *piVar1 + -1;
  if (*piVar1 == 0 || SBORROW4(iVar4,1) != *piVar1 < 0) {
    if (((*(byte *)(lVar2 + 0x2c) & 1) != 0) && (lVar3 = *(longlong *)(lVar2 + 0x18), lVar3 != 0)) {
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(lVar3);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(lVar3);
    }
    if (DAT_14011ca28 != 0) {
      iVar4 = (*DAT_14011ca60)(lVar2);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar2);
  }
  return 0;
}

