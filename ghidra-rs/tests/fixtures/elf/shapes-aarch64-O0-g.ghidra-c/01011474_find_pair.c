
int find_pair(int *a,int n,int target)

{
  int local_1c;
  int local_18;
  int local_14;
  
                    /* Unresolved local var: int found@[???] */
  local_14 = -1;
                    /* Unresolved local var: int i@[???] */
  local_18 = 0;
  do {
    local_1c = local_18;
    if (n <= local_18) {
      return local_14;
    }
    do {
      local_1c = local_1c + 1;
      if ((n <= local_1c) || (1000 < a[local_18] + a[local_1c])) goto LAB_01011574;
    } while ((a[local_18] == a[local_1c]) || (a[local_18] + a[local_1c] != target));
    local_14 = local_1c + local_18 * 0x10;
LAB_01011574:
    if (-1 < local_14) {
      return local_14;
    }
    local_18 = local_18 + 1;
  } while( true );
}

