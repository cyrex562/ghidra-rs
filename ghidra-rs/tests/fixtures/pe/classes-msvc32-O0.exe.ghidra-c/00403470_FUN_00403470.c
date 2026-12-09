
undefined1 __thiscall FUN_00403470(void *this,int *param_1)

{
  undefined1 local_c;
  
  if ((*(int *)this == *param_1) && (*(int *)((int)this + 4) == param_1[1])) {
    local_c = 1;
  }
  else {
    local_c = 0;
  }
  return local_c;
}

