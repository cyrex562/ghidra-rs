
int list_sum(node *param_1)

{
  int iVar1;
  
  iVar1 = 0;
  for (; param_1 != (node *)0x0; param_1 = param_1->next) {
    iVar1 = param_1->value + iVar1;
  }
  return iVar1;
}

