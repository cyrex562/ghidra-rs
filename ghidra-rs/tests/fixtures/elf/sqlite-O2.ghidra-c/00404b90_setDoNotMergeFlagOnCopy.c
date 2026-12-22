
void setDoNotMergeFlagOnCopy(long *param_1)

{
  int iVar1;
  char *pcVar2;
  
  iVar1 = (int)param_1[0x13];
  pcVar2 = &dummy_68;
  if (*(char *)(*param_1 + 99) == '\0') {
    pcVar2 = (char *)(param_1[0x12] + (long)(iVar1 + -1) * 0x18);
  }
  if ((*pcVar2 == 'N') && (0 < iVar1)) {
    *(undefined2 *)(param_1[0x12] + ((long)iVar1 * 3 + -3) * 8 + 2) = 1;
    return;
  }
  return;
}

