
void FUN_1400d14b0(void)

{
  code *pcVar1;
  
  pcVar1 = *(code **)PTR_DAT_14011e760;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    pcVar1 = *(code **)(PTR_DAT_14011e760 + 8);
    PTR_DAT_14011e760 = PTR_DAT_14011e760 + 8;
  }
  return;
}

