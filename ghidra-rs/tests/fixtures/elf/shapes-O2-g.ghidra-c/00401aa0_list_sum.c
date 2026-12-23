
int list_sum(node *n)

{
  int iVar1;
  
  iVar1 = 0;
  if (n == (node *)0x0) {
    return 0;
  }
  do {
    iVar1 = iVar1 + n->value;
    n = n->next;
  } while (n != (node *)0x0);
  return iVar1;
}

