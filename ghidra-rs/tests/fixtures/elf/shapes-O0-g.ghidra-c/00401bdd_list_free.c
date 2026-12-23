
void list_free(node *n)

{
  node *pnVar1;
  node *n_local;
  node *next;
  
  n_local = n;
  while (n_local != (node *)0x0) {
    pnVar1 = n_local->next;
    free(n_local);
    n_local = pnVar1;
  }
  return;
}

