
int list_sum(node *n)

{
  node *n_local;
  int s;
  
  s = 0;
  for (n_local = n; n_local != (node *)0x0; n_local = n_local->next) {
    s = s + n_local->value;
  }
  return s;
}

