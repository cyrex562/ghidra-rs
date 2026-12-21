
void FUN_180002170(void)

{
  code *pcVar1;
  
  pcVar1 = *(code **)PTR_DAT_180037060;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    pcVar1 = *(code **)(PTR_DAT_180037060 + 8);
    PTR_DAT_180037060 = PTR_DAT_180037060 + 8;
  }
  return;
}

