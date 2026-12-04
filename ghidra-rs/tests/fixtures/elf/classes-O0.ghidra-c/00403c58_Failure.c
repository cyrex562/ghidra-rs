
/* Failure::Failure(int, char const*) */

void __thiscall Failure::Failure(Failure *this,int param_1,char *param_2)

{
  *(int *)this = param_1;
  *(char **)(this + 8) = param_2;
  return;
}

