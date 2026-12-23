
int list_sum(node *n)

{
  int local_c;
  node *local_8;
  
                    /* Unresolved local var: int s@[???] */
  local_c = 0;
  for (local_8 = n; local_8 != (node *)0x0; local_8 = local_8->next) {
    local_c = local_c + local_8->value;
  }
  return local_c;
}

