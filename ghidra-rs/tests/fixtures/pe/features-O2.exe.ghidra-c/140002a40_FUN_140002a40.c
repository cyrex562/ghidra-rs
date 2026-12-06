
void FUN_140002a40(void)

{
  code *pcVar1;
  
  pcVar1 = *(code **)PTR_DAT_140038018;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    pcVar1 = *(code **)(PTR_DAT_140038018 + 8);
    PTR_DAT_140038018 = PTR_DAT_140038018 + 8;
  }
  return;
}

