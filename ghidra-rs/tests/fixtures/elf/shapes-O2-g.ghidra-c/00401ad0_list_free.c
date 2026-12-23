
void list_free(node *n)

{
  node *pnVar1;
  
  if (n == (node *)0x0) {
    return;
  }
  do {
                    /* Unresolved local var: node * next@[???] */
    pnVar1 = n->next;
    free(n);
    n = pnVar1;
  } while (pnVar1 != (node *)0x0);
  return;
}

