
int list_sum(node *n)

{
  int iVar1;
  
                    /* Unresolved local var: int s@[???] */
  iVar1 = 0;
  for (; n != (node *)0x0; n = n->next) {
    iVar1 = iVar1 + n->value;
  }
  return iVar1;
}

