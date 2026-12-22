
void list_free(long param_1)

{
  if (param_1 == 0) {
    return;
  }
  do {
    param_1 = *(long *)(param_1 + 8);
    FUN_010176b8();
  } while (param_1 != 0);
  return;
}

