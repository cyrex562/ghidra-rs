
int find_sub(char *param_1,char *param_2)

{
  char *pcVar1;
  int local_2c;
  
  pcVar1 = strstr(param_1,param_2);
  if (pcVar1 == (char *)0x0) {
    local_2c = -1;
  }
  else {
    local_2c = (int)pcVar1 - (int)param_1;
  }
  return local_2c;
}

