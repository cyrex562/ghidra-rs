
void verifyDbFile(long param_1)

{
  int iVar1;
  char *pcVar2;
  undefined8 uVar3;
  undefined1 auStack_120 [20];
  int local_10c;
  undefined1 auStack_a0 [8];
  long local_98;
  
  if ((*(ushort *)(param_1 + 0x1e) >> 7 & 1) == 0) {
    iVar1 = (*(code *)PTR_fstat64_01118790)(*(undefined4 *)(param_1 + 0x18),auStack_120);
    if (iVar1 == 0) {
      if (local_10c == 1) {
        if (*(long *)(param_1 + 0x10) == 0) {
          return;
        }
        iVar1 = (*(code *)PTR_stat64_01118778)(*(undefined8 *)(param_1 + 0x38),auStack_a0);
        if ((iVar1 == 0) && (local_98 == *(long *)(*(long *)(param_1 + 0x10) + 8))) {
          return;
        }
        uVar3 = *(undefined8 *)(param_1 + 0x38);
        pcVar2 = "file renamed while open: %s";
      }
      else if (local_10c == 0) {
        uVar3 = *(undefined8 *)(param_1 + 0x38);
        pcVar2 = "file unlinked while open: %s";
      }
      else {
        uVar3 = *(undefined8 *)(param_1 + 0x38);
        pcVar2 = "multiple links to file: %s";
      }
    }
    else {
      uVar3 = *(undefined8 *)(param_1 + 0x38);
      pcVar2 = "cannot fstat db file %s";
    }
    sqlite3_log(0x1c,pcVar2,uVar3);
  }
  return;
}

