
void sqlite3WalEndReadTransaction(long param_1)

{
  if (*(char *)(param_1 + 0x40) != '\0') {
    if (*(char *)(param_1 + 0x3f) == '\0') {
      (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,9);
    }
    *(undefined1 *)(param_1 + 0x40) = 0;
    *(undefined4 *)(param_1 + 0x7c) = 0;
    *(undefined1 *)(param_1 + 0x43) = 0;
  }
  if (-1 < *(short *)(param_1 + 0x3c)) {
    if (*(char *)(param_1 + 0x3f) == '\0') {
      (**(code **)(**(long **)(param_1 + 8) + 0x70))
                (*(long **)(param_1 + 8),*(short *)(param_1 + 0x3c) + 3,1,5);
    }
    *(undefined2 *)(param_1 + 0x3c) = 0xffff;
  }
  return;
}

