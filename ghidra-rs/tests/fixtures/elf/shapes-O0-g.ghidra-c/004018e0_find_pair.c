
int find_pair(int *a,int n,int target)

{
  int target_local;
  int n_local;
  int *a_local;
  int found;
  int i;
  int j;
  
  found = -1;
  i = 0;
  do {
    j = i;
    if (n <= i) {
      return found;
    }
    do {
      j = j + 1;
      if ((n <= j) || (1000 < a[j] + a[i])) goto LAB_004019d5;
    } while ((a[i] == a[j]) || (target != a[j] + a[i]));
    found = j + i * 0x10;
LAB_004019d5:
    if (-1 < found) {
      return found;
    }
    i = i + 1;
  } while( true );
}

