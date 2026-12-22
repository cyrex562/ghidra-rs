
void computeYMD_HMS(long param_1)

{
  if (*(char *)(param_1 + 0x2a) == '\0') {
    computeYMD_part_0();
  }
  if (*(char *)(param_1 + 0x2b) == '\0') {
    computeHMS_part_0();
    return;
  }
  return;
}

