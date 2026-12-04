
void FUN_140002520(void)

{
  code *pcVar1;
  
  pcVar1 = *(code **)PTR_DAT_140037070;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    pcVar1 = *(code **)(PTR_DAT_140037070 + 8);
    PTR_DAT_140037070 = PTR_DAT_140037070 + 8;
  }
  return;
}

