
char FUN_140004910(char *param_1,char param_2)

{
  char cVar1;
  
  LOCK();
  cVar1 = *param_1;
  *param_1 = *param_1 - param_2;
  UNLOCK();
  return cVar1;
}

