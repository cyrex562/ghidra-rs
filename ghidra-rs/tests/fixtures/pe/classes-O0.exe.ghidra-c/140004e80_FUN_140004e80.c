
void FUN_140004e80(void)

{
  code *pcVar1;
  
  pcVar1 = *(code **)PTR_DAT_140072018;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    pcVar1 = *(code **)(PTR_DAT_140072018 + 8);
    PTR_DAT_140072018 = PTR_DAT_140072018 + 8;
  }
  return;
}

