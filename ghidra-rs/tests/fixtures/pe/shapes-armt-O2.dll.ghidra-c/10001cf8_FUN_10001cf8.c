
void FUN_10001cf8(void)

{
  code *pcVar1;
  
  pcVar1 = (code *)*DAT_10036060;
  while (pcVar1 != (code *)0x0) {
    (*pcVar1)();
    DAT_10036060 = DAT_10036060 + 1;
    pcVar1 = (code *)*DAT_10036060;
  }
  return;
}

