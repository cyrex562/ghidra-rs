
/* WARNING: Unknown calling convention */

void list_free(node *n)

{
  node *pnVar1;
  node *next;
  
  while (n != (node *)0x0) {
    pnVar1 = n->next;
    free(n);
    n = pnVar1;
  }
  return;
}

