
void FUN_140020300(longlong param_1,int param_2)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  longlong *plVar4;
  longlong lVar5;
  
  if (DAT_14011ea80 != 0) {
    plVar4 = &DAT_14011ea80;
    lVar2 = DAT_14011ea80;
    do {
      if (*(int *)(lVar2 + 0x8c) == 0) {
        if (0 < *(int *)(lVar2 + 0x74)) {
          lVar3 = 0;
          lVar5 = 0;
          do {
            (*(code *)PTR_UnmapViewOfFile_14011c590)
                      (*(undefined8 *)(*(longlong *)(lVar2 + 0x80) + 8 + lVar3));
            param_1 = *(longlong *)(*(longlong *)(lVar2 + 0x80) + lVar3);
            (*(code *)PTR_CloseHandle_14011c050)();
            lVar5 = lVar5 + 1;
            lVar3 = lVar3 + 0x10;
          } while (lVar5 < *(int *)(lVar2 + 0x74));
        }
        if (*(longlong *)(lVar2 + 0x20) - 1U < 0xfffffffffffffffe) {
          param_1 = lVar2 + 0x10;
          FUN_14001d2e0(param_1);
        }
        if (param_2 != 0) {
          if (DAT_14011ea70 != (code *)0x0) {
            (*DAT_14011ea70)();
          }
          FUN_140007680(param_1,*(undefined8 *)(lVar2 + 8));
          if (DAT_14011ea78 != (code *)0x0) {
            (*DAT_14011ea78)();
          }
        }
        *plVar4 = *(longlong *)(lVar2 + 0x98);
        lVar3 = *(longlong *)(lVar2 + 0x80);
        if (lVar3 != 0) {
          if (DAT_14011ca28 != 0) {
            iVar1 = (*DAT_14011ca60)(lVar3);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(lVar3);
        }
        if (DAT_14011ca28 != 0) {
          iVar1 = (*DAT_14011ca60)(lVar2);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)();
        param_1 = lVar2;
      }
      else {
        plVar4 = (longlong *)(lVar2 + 0x98);
      }
      lVar2 = *plVar4;
    } while (lVar2 != 0);
  }
  return;
}

