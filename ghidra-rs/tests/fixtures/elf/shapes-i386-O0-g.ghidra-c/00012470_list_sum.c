
/* WARNING: Unknown calling convention */

int list_sum(node *n)

{
  int s;
  
  s = 0;
  for (; n != (node *)0x0; n = n->next) {
    s = n->value + s;
  }
  return s;
}

