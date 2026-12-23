
void setResultStrOrError(long *param_1,undefined8 param_2,int param_3)

{
  bool bVar1;
  int iVar2;
  long lVar3;
  
  iVar2 = sqlite3VdbeMemSetStr(*param_1,param_2,(long)param_3);
  if (iVar2 != 0) {
    if (iVar2 == 0x12) {
      lVar3 = *param_1;
      *(undefined4 *)((long)param_1 + 0x24) = 0x12;
      if (*(long *)(lVar3 + 0x28) == 0) {
        bVar1 = false;
      }
      else {
        bVar1 = *(int *)(*(long *)(lVar3 + 0x28) + 0x88) < 0x16;
      }
      if (((*(ushort *)(lVar3 + 8) & 0x2400) != 0) || (*(int *)(lVar3 + 0x20) != 0)) {
        vdbeMemClear(lVar3);
      }
      *(undefined8 *)(lVar3 + 0x30) = 0;
      *(char **)(lVar3 + 0x10) = "string or blob too big";
      *(undefined4 *)(lVar3 + 0xc) = 0x16;
      *(undefined2 *)(lVar3 + 8) = 0xa02;
      *(undefined1 *)(lVar3 + 10) = 1;
      if (((bVar1) && (*(long *)(lVar3 + 0x28) != 0)) &&
         (lVar3 = *(long *)(*(long *)(lVar3 + 0x28) + 0x158), lVar3 != 0)) {
        *(undefined4 *)(lVar3 + 0x18) = 0x12;
        *(int *)(lVar3 + 0x30) = *(int *)(lVar3 + 0x30) + 1;
      }
    }
    else {
      lVar3 = *param_1;
      if ((*(ushort *)(lVar3 + 8) & 0x2400) == 0) {
        *(undefined2 *)(lVar3 + 8) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        lVar3 = *param_1;
      }
      lVar3 = *(long *)(lVar3 + 0x28);
      *(undefined4 *)((long)param_1 + 0x24) = 7;
      if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
        *(undefined1 *)(lVar3 + 99) = 1;
        if (0 < *(int *)(lVar3 + 0xdc)) {
          *(undefined4 *)(lVar3 + 400) = 1;
        }
        *(undefined2 *)(lVar3 + 0x19c) = 0;
        *(int *)(lVar3 + 0x198) = *(int *)(lVar3 + 0x198) + 1;
        if (*(long *)(lVar3 + 0x158) != 0) {
          *(undefined4 *)(*(long *)(lVar3 + 0x158) + 0x18) = 7;
        }
      }
    }
  }
  return;
}

