
void pageReinit(long param_1)

{
  short sVar1;
  
  if (**(char **)(param_1 + 0x10) != '\0') {
    sVar1 = *(short *)(param_1 + 0x36);
    **(char **)(param_1 + 0x10) = '\0';
    if (1 < sVar1) {
      btreeInitPage();
      return;
    }
  }
  return;
}

