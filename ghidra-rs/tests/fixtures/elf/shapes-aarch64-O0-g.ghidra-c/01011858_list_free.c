
void list_free(node *n)

{
  node *pnVar1;
  node *local_18;
  
  local_18 = n;
  while (local_18 != (node *)0x0) {
                    /* Unresolved local var: node * next@[DW_OP_breg31(sp): 0] */
    pnVar1 = local_18->next;
    free(local_18);
    local_18 = pnVar1;
  }
  return;
}

