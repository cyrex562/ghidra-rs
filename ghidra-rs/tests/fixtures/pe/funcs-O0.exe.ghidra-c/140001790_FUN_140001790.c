
void FUN_140001790(void)

{
  code *pcVar1;
  
  pcVar1 = *(code **)PTR_DAT_140037018;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    pcVar1 = *(code **)(PTR_DAT_140037018 + 8);
    PTR_DAT_140037018 = PTR_DAT_140037018 + 8;
  }
  return;
}

