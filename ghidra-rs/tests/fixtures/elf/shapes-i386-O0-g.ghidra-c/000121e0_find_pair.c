
/* WARNING: Unknown calling convention */

int find_pair(int *a,int n,int target)

{
  int j;
  int i;
  int found;
  
  found = -1;
  i = 0;
  do {
    j = i;
    if (n <= i) {
      return found;
    }
    do {
      j = j + 1;
      if ((n <= j) || (1000 < a[i] + a[j])) goto LAB_0001227d;
    } while ((a[i] == a[j]) || (a[i] + a[j] != target));
    found = i * 0x10 + j;
LAB_0001227d:
    if (-1 < found) {
      return found;
    }
    i = i + 1;
  } while( true );
}

