
void die(uint param_1)

{
  code *pcVar1;
  
  printf((char *)0x26b4,(ulonglong)param_1);
  exit(param_1);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

