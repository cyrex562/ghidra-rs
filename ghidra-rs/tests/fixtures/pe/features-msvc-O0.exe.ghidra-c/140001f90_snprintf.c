
/* Library Function - Single Match
    snprintf
   
   Library: Visual Studio 2019 Release */

int snprintf(char *param_1,size_t param_2,char *param_3,undefined8 param_4)

{
  int iVar1;
  undefined8 local_res20;
  
  local_res20 = param_4;
  iVar1 = vsnprintf(param_1,param_2,param_3,(va_list)&local_res20);
  return iVar1;
}

