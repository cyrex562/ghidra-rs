
void sqlite3_free_filename(long param_1)

{
  if (param_1 == 0) {
    return;
  }
  for (; (((*(char *)(param_1 + -1) != '\0' || (*(char *)(param_1 + -2) != '\0')) ||
          (*(char *)(param_1 + -3) != '\0')) || (*(char *)(param_1 + -4) != '\0'));
      param_1 = param_1 + -1) {
  }
  sqlite3_free(param_1 + -4);
  return;
}

