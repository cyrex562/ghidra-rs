
void verifyDbFile(long param_1)

{
  int iVar1;
  long in_FS_OFFSET;
  undefined1 auStack_138 [16];
  long local_128;
  undefined1 local_a8 [8];
  long local_a0;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(byte *)(param_1 + 0x1e) & 0x80) == 0) {
    iVar1 = (*(code *)PTR_fstat64_004db280)(*(undefined4 *)(param_1 + 0x18),auStack_138);
    if (iVar1 == 0) {
      if (local_128 == 0) {
        sqlite3_log(0x1c,"file unlinked while open: %s",*(undefined8 *)(param_1 + 0x38));
      }
      else if (local_128 == 1) {
        if (*(long *)(param_1 + 0x10) != 0) {
          iVar1 = (*(code *)PTR_stat64_004db268)(*(undefined8 *)(param_1 + 0x38),local_a8);
          if ((iVar1 != 0) || (local_a0 != *(long *)(*(long *)(param_1 + 0x10) + 8))) {
            sqlite3_log(0x1c,"file renamed while open: %s",*(undefined8 *)(param_1 + 0x38));
          }
        }
      }
      else {
        sqlite3_log(0x1c,"multiple links to file: %s",*(undefined8 *)(param_1 + 0x38));
      }
    }
    else {
      sqlite3_log(0x1c,"cannot fstat db file %s",*(undefined8 *)(param_1 + 0x38));
    }
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

