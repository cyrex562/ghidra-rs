
void swap_ref(int *a,int *b)

{
  int iVar1;
  int *b_local;
  int *a_local;
  int t;
  
  iVar1 = *a;
  *a = *b;
  *b = iVar1;
  return;
}

