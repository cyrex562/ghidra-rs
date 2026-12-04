
void FUN_140002470(void)

{
  code *pcVar1;
  
  pcVar1 = *(code **)PTR_DAT_14006f018;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    pcVar1 = *(code **)(PTR_DAT_14006f018 + 8);
    PTR_DAT_14006f018 = PTR_DAT_14006f018 + 8;
  }
  return;
}

