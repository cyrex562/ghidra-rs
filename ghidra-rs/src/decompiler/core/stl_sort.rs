//! `std::sort` as libstdc++ implements it (`bits/stl_algo.h`, `bits/stl_heap.h`; ported from GCC 15.2.0's headers).
//!
//! `std::sort` is not stable, and the order it leaves equal elements in is the library's. The decompiler's
//! `Merge::mergeLinear` sorts with a comparator that has ties, so where the C++ sorts more than one insertion
//! sort's worth of elements the result is only reproducible with the library's algorithm. The reference is stock
//! Ghidra on Linux, whose `os/linux_x86_64/decompile` is built against libstdc++ (the Windows build uses the
//! Microsoft STL, whose order differs for ties).
//!
//! The algorithm: `__introsort_loop` (median-of-three pivot moved to the front, Hoare-style unguarded partition,
//! recursion on the upper part and a loop on the lower, ranges of at most [`THRESHOLD`] left alone, heap sort via
//! `__partial_sort` when the depth limit `2 * floor(log2 n)` is exhausted), then `__final_insertion_sort` (guarded
//! insertion sort of the first [`THRESHOLD`] elements, unguarded insertion sort of the rest).

/// `_S_threshold`: the introsort leaves ranges of at most this many elements to the final insertion sort.
const THRESHOLD: usize = 16;

/// Sort `v` as libstdc++'s `std::sort(v.begin(), v.end(), less)` does. `less` is the strict weak order `<`.
pub fn stl_sort_by<T: Copy>(v: &mut [T], mut less: impl FnMut(&T, &T) -> bool) {
    let n = v.len();
    if n == 0 {
        return;
    }
    // `std::__lg(n) * 2`
    let depth_limit = 2 * (usize::BITS - 1 - n.leading_zeros()) as usize;
    introsort_loop(v, 0, n, depth_limit, &mut less);
    final_insertion_sort(v, n, &mut less);
}

/// [`stl_sort_by`] for elements that are not `Copy`: the order is computed on indices and the elements are then
/// moved into it, which gives the same permutation `std::sort` would.
pub fn stl_sort_vec_by<T>(v: &mut Vec<T>, less: impl Fn(&T, &T) -> bool) {
    let mut idx: Vec<usize> = (0..v.len()).collect();
    stl_sort_by(&mut idx, |&a, &b| less(&v[a], &v[b]));
    let mut slots: Vec<Option<T>> = std::mem::take(v).into_iter().map(Some).collect();
    v.extend(idx.into_iter().map(|i| slots[i].take().expect("a permutation visits each element once")));
}

/// `std::partial_sort(first, last, last, less)`: heap sort of the whole slice (the introsort's fallback).
pub fn stl_heap_sort_by<T: Copy>(v: &mut [T], mut less: impl FnMut(&T, &T) -> bool) {
    let n = v.len();
    partial_sort(v, 0, n, n, &mut less);
}

/// `__introsort_loop`
fn introsort_loop<T: Copy>(v: &mut [T], first: usize, mut last: usize, mut depth_limit: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    while last - first > THRESHOLD {
        if depth_limit == 0 {
            partial_sort(v, first, last, last, less);
            return;
        }
        depth_limit -= 1;
        let cut = unguarded_partition_pivot(v, first, last, less);
        introsort_loop(v, cut, last, depth_limit, less);
        last = cut;
    }
}

/// `__unguarded_partition_pivot`
fn unguarded_partition_pivot<T: Copy>(v: &mut [T], first: usize, last: usize, less: &mut impl FnMut(&T, &T) -> bool) -> usize {
    let mid = first + (last - first) / 2;
    move_median_to_first(v, first, first + 1, mid, last - 1, less);
    unguarded_partition(v, first + 1, last, first, less)
}

/// `__move_median_to_first`: swap the median of `v[a]`, `v[b]`, `v[c]` into `v[result]`.
fn move_median_to_first<T: Copy>(v: &mut [T], result: usize, a: usize, b: usize, c: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    if less(&v[a], &v[b]) {
        if less(&v[b], &v[c]) {
            v.swap(result, b);
        } else if less(&v[a], &v[c]) {
            v.swap(result, c);
        } else {
            v.swap(result, a);
        }
    } else if less(&v[a], &v[c]) {
        v.swap(result, a);
    } else if less(&v[b], &v[c]) {
        v.swap(result, c);
    } else {
        v.swap(result, b);
    }
}

/// `__unguarded_partition`: the pivot is at `pivot`; the scans are bounded by it and by the elements already swapped.
fn unguarded_partition<T: Copy>(v: &mut [T], mut first: usize, mut last: usize, pivot: usize, less: &mut impl FnMut(&T, &T) -> bool) -> usize {
    loop {
        while less(&v[first], &v[pivot]) {
            first += 1;
        }
        last -= 1;
        while less(&v[pivot], &v[last]) {
            last -= 1;
        }
        if first >= last {
            return first;
        }
        v.swap(first, last);
        first += 1;
    }
}

/// `__final_insertion_sort`
fn final_insertion_sort<T: Copy>(v: &mut [T], n: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    if n > THRESHOLD {
        insertion_sort(v, 0, THRESHOLD, less);
        for i in THRESHOLD..n {
            unguarded_linear_insert(v, i, less);
        }
    } else {
        insertion_sort(v, 0, n, less);
    }
}

/// `__insertion_sort`
fn insertion_sort<T: Copy>(v: &mut [T], first: usize, last: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    if first == last {
        return;
    }
    for i in first + 1..last {
        if less(&v[i], &v[first]) {
            let val = v[i];
            v.copy_within(first..i, first + 1);
            v[first] = val;
        } else {
            unguarded_linear_insert(v, i, less);
        }
    }
}

/// `__unguarded_linear_insert`: insert `v[last]` leftwards; an element not greater than it must exist before.
fn unguarded_linear_insert<T: Copy>(v: &mut [T], mut last: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    let val = v[last];
    let mut next = last;
    while less(&val, &v[next - 1]) {
        next -= 1;
        v[last] = v[next];
        last = next;
    }
    v[last] = val;
}

/// `__partial_sort(first, middle, last)`: `__heap_select` then `__sort_heap`.
fn partial_sort<T: Copy>(v: &mut [T], first: usize, middle: usize, last: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    make_heap(v, first, middle, less);
    for i in middle..last {
        if less(&v[i], &v[first]) {
            pop_heap(v, first, middle, i, less);
        }
    }
    let mut end = middle;
    while end - first > 1 {
        end -= 1;
        pop_heap(v, first, end, end, less);
    }
}

/// `__make_heap`
fn make_heap<T: Copy>(v: &mut [T], first: usize, last: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    if last - first < 2 {
        return;
    }
    let len = (last - first) as isize;
    let mut parent = (len - 2) / 2;
    loop {
        let value = v[first + parent as usize];
        adjust_heap(v, first, parent, len, value, less);
        if parent == 0 {
            return;
        }
        parent -= 1;
    }
}

/// `__pop_heap(first, last, result)`: move the top to `result` and sift `v[result]`'s old value in.
fn pop_heap<T: Copy>(v: &mut [T], first: usize, last: usize, result: usize, less: &mut impl FnMut(&T, &T) -> bool) {
    let value = v[result];
    v[result] = v[first];
    adjust_heap(v, first, 0, (last - first) as isize, value, less);
}

/// `__adjust_heap`: sink the hole at `hole` to a leaf following the larger child, then `__push_heap` the value up.
fn adjust_heap<T: Copy>(v: &mut [T], first: usize, mut hole: isize, len: isize, value: T, less: &mut impl FnMut(&T, &T) -> bool) {
    let top = hole;
    let mut second = hole;
    while second < (len - 1) / 2 {
        second = 2 * (second + 1);
        if less(&v[first + second as usize], &v[first + (second - 1) as usize]) {
            second -= 1;
        }
        v[first + hole as usize] = v[first + second as usize];
        hole = second;
    }
    if len & 1 == 0 && second == (len - 2) / 2 {
        second = 2 * (second + 1);
        v[first + hole as usize] = v[first + (second - 1) as usize];
        hole = second - 1;
    }
    // `__push_heap`
    let mut parent = (hole - 1) / 2;
    while hole > top && less(&v[first + parent as usize], &value) {
        v[first + hole as usize] = v[first + parent as usize];
        hole = parent;
        parent = (hole - 1) / 2;
    }
    v[first + hole as usize] = value;
}

#[cfg(test)]
mod tests {
    use super::*;

    enum Expected {
        Order(&'static [usize]),
        /// FNV-1a over the original indices in sorted order
        Hash(u64),
    }

    fn fnv(xs: &[usize]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &x in xs {
            h ^= x as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    /// `(key, original index)` pairs from the same generator the C++ program used.
    fn pairs(n: usize, k: u64) -> Vec<(u64, usize)> {
        let mut x: u64 = 12345 + n as u64;
        (0..n)
            .map(|i| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                ((x >> 33) % k, i)
            })
            .collect()
    }

    /// Expected index orders, produced by compiling the same sort with g++ 15.2.0 (libstdc++ `std::sort`, or
    /// `std::partial_sort(begin, end, end)` where the flag is set) over `(key, index)` pairs compared by key only.
    const CASES: &[(usize, u64, bool, Expected)] = &[
    (10, 3, false, Expected::Order(&[2, 8, 0, 3, 7, 1, 4, 5, 6, 9])),
    (17, 4, false, Expected::Order(&[1, 13, 8, 7, 4, 2, 9, 0, 14, 16, 5, 6, 15, 3, 10, 11, 12])),
    (33, 5, false, Expected::Order(&[0, 20, 27, 29, 8, 9, 14, 1, 24, 25, 26, 7, 3, 11, 12, 30, 28, 21, 10, 15, 17, 6, 31, 4, 32, 23, 22, 19, 18, 16, 13, 5, 2])),
    (100, 7, false, Expected::Order(&[10, 41, 19, 38, 35, 33, 15, 49, 94, 52, 96, 54, 55, 56, 77, 3, 68, 90, 29, 89, 70, 40, 42, 43, 85, 47, 80, 75, 12, 18, 2, 57, 17, 20, 98, 58, 37, 61, 76, 64, 24, 72, 25, 91, 26, 97, 53, 95, 51, 78, 31, 16, 86, 22, 23, 93, 69, 32, 65, 34, 62, 4, 59, 21, 7, 81, 13, 88, 82, 99, 50, 11, 36, 30, 71, 28, 27, 46, 9, 60, 63, 5, 44, 14, 92, 8, 6, 1, 87, 39, 84, 83, 45, 48, 79, 0, 66, 74, 73, 67])),
    (1000, 20, false, Expected::Hash(0xa1f72a0b7145d57d)),
    (17, 4, true, Expected::Order(&[7, 8, 1, 4, 13, 16, 2, 9, 0, 14, 15, 5, 6, 3, 10, 11, 12])),
    (100, 7, true, Expected::Order(&[33, 94, 35, 54, 56, 77, 55, 41, 15, 96, 10, 19, 38, 3, 68, 52, 49, 85, 70, 18, 80, 90, 42, 89, 47, 12, 40, 29, 43, 75, 2, 72, 17, 57, 76, 20, 64, 98, 24, 25, 37, 91, 58, 61, 31, 16, 78, 86, 22, 95, 97, 51, 26, 53, 23, 65, 32, 7, 34, 69, 81, 21, 4, 93, 13, 59, 62, 63, 71, 36, 82, 9, 88, 46, 11, 5, 99, 50, 27, 28, 60, 30, 66, 67, 8, 73, 74, 39, 79, 83, 84, 1, 87, 44, 45, 92, 48, 0, 6, 14])),
    ];

    #[test]
    fn ties_match_libstdcxx() {
        for (n, k, heap, expected) in CASES {
            let mut v = pairs(*n, *k);
            if *heap {
                stl_heap_sort_by(&mut v, |a, b| a.0 < b.0);
            } else {
                stl_sort_by(&mut v, |a, b| a.0 < b.0);
            }
            let order: Vec<usize> = v.iter().map(|p| p.1).collect();
            match expected {
                Expected::Order(o) => assert_eq!(&order[..], *o, "n={n} k={k} heap={heap}"),
                Expected::Hash(h) => assert_eq!(fnv(&order), *h, "n={n} k={k} heap={heap}"),
            }
        }
    }

    #[test]
    fn sorts_many_lengths_and_key_ranges() {
        for n in (0..140).chain([255, 256, 257, 1000, 2049]) {
            for k in [1u64, 2, 3, 10, 1 << 20] {
                let mut v = pairs(n, k);
                let mut want: Vec<u64> = v.iter().map(|p| p.0).collect();
                want.sort();
                stl_sort_by(&mut v, |a, b| a.0 < b.0);
                assert_eq!(v.iter().map(|p| p.0).collect::<Vec<_>>(), want, "n={n} k={k}");
                // a permutation of the input
                let mut idx: Vec<usize> = v.iter().map(|p| p.1).collect();
                idx.sort();
                assert_eq!(idx, (0..n).collect::<Vec<_>>());
                let mut h = pairs(n, k);
                stl_heap_sort_by(&mut h, |a, b| a.0 < b.0);
                assert_eq!(h.iter().map(|p| p.0).collect::<Vec<_>>(), want, "heap n={n} k={k}");
            }
        }
    }

    #[test]
    fn sorted_and_reversed_inputs() {
        for n in [17usize, 100, 1000] {
            let mut up: Vec<usize> = (0..n).collect();
            stl_sort_by(&mut up, |a, b| a < b);
            assert_eq!(up, (0..n).collect::<Vec<_>>());
            let mut down: Vec<usize> = (0..n).rev().collect();
            stl_sort_by(&mut down, |a, b| a < b);
            assert_eq!(down, (0..n).collect::<Vec<_>>());
        }
    }

    #[test]
    fn vec_variant_gives_the_same_order_for_non_copy_elements() {
        for n in [0usize, 5, 17, 100, 1000] {
            let items: Vec<(u64, usize)> = (0..n).map(|i| ((i as u64 * 7919) % 5, i)).collect();
            let mut copy = items.clone();
            stl_sort_by(&mut copy, |a, b| a.0 < b.0);
            let mut owned: Vec<(String, usize)> = items.iter().map(|&(k, i)| (k.to_string(), i)).collect();
            stl_sort_vec_by(&mut owned, |a, b| a.0 < b.0);
            assert_eq!(copy.iter().map(|p| p.1).collect::<Vec<_>>(), owned.iter().map(|p| p.1).collect::<Vec<_>>());
        }
    }
}
