#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>



typedef struct {
    int x;
    int y;
} Point;

void shuffle(Point *points, int n) {
    for (int i = n - 1; i > 0; i--) {
        int j = rand() % (i + 1);
        Point temp = points[i];
        points[i] = points[j];
        points[j] = temp;
    }
}

int Det(int t[3][3]){
    int k = t[0][0]*(t[1][1]*t[2][2] - t[1][2]*t[2][1]);
    int l = t[0][1]*(t[1][0]*t[2][2]- t[1][2]*t[2][0]);
    int m = t[0][2]*(t[1][0]*t[2][1] - t[1][1]*t[2][0]);
    return k - l + m;
}

/*JOIN : exoyme pinaka A kai vriskoyme det(A), exoyme pinaka A_a,(pinakas A me proti stilh na vazoyme y) A_b, (defteri stili)
 A_c (pinakas opoy sthn trhth stili anti 
1 vazomye to y se oles tis grammes) kai vriskoyme det(A_c) etsi oste na xrhsimopoyhsoyme toys tipous 
a=det(A_a)/det(A)
b=det(A_b) det(A)
c = det(A_c) / det(a)*/

void split(int secret) {
    srand(time(NULL));
    int a = rand() % 10 + 1;
    int b = rand() % 10 + 1;
    printf("Randomly selected a = %d, b = %d\n", a, b);
    
    FILE *file = fopen("password.txt", "w"); /*each  call, deletes any previous writes*/
    if (file == NULL){
        printf("Error opening file\n");
        return;
    }
    fprintf(file, "%d", secret);
    fclose(file);
    
    for (int i = 1; i <= 10; i++) {
        int y = a * i * i + b * i + secret;
        printf("Point (%d, %d)\n", i, y);
    }
}


int join(Point p1, Point p2, Point p3, int count){
    int a, b, pass;
    

    /*pinakas A*/
    int A[3][3]={{p1.x*p1.x, p1.x, 1},
                 {p2.x*p2.x, p2.x, 1},
                 {p3.x*p3.x, p3.x, 1}};


    

    /*vriskoyme Det(A)*/
    int Det_A = Det(A);
    
    /*ftiaxnoume pinaka A_a, A_b, A_c*/
    int A_a[3][3]={
        {p1.y, p1.x, 1},
        {p2.y, p2.x, 1},
        {p3.y, p3.x, 1}
    };


    int A_b[3][3]={
        {p1.x*p1.x, p1.y, 1},
        {p2.x*p2.x, p2.y, 1},
        {p3.x*p3.x, p3.y, 1}
    };
            
    int A_c[3][3]={
        {p1.x*p1.x, p1.x, p1.y},
        {p2.x*p2.x, p2.x, p2.y},
        {p3.x*p3.x, p3.x, p3.y}
                
    };

    int Det_Aa = Det(A_a);
    int Det_Ab = Det(A_b);
    int Det_Ac = Det(A_c);
    a = Det_Aa / Det_A;
    b = Det_Ab / Det_A;
    pass = Det_Ac / Det_A;
    printf("Computed that:\na = %d\nb = %d\n", a,b);
    return pass;

}

int main(int argc, char *argv[]){
    srand(time(NULL));
    int pass;

    if(argc<2){
        printf("usage:\n ./vault split <code>\n or ./vault join <shares>\n");
        return 1;
    }
    if(strcmp(argv[1], "split")==0){
        split(atoi(argv[2]));
    }
    else if((strcmp(argv[1], "join")==0 ) && argc>=8 && argc%2==0 ){
        Point p1, p2,p3;
        
        Point points[10];
        int count = argc - 2;
        printf("Share count is %d\n", count/2);
        for(int i=0; i<count/2; i++){
            printf("f(%d) = %d\n", atoi(argv[2 + i * 2]), atoi(argv[2 + i * 2 + 1]));
        }


    
        for(int i=0; i<count/2; i++){
            points[i].x = atoi(argv[2 + i * 2]);
            points[i].y = atoi(argv[2 + i * 2 + 1]);
        }
    
        //printf("shmeia : %d %d\n", points[1].x, points[1].y);

        int used[10] = {0};
        int chosen[3];
        int i = 0;

        while (i < 3) {
            int r = rand() % count/2;
            if (!used[r]) {
                chosen[i++] = r;
                used[r] = 1;
            }
        }
        
        
        p1.x = (points[chosen[0]].x);
        p1.y = (points[chosen[0]].y);

        p2.x = (points[chosen[1]].x);
        p2.y = (points[chosen[1]].y);

        p3.x =( points[chosen[2]].x);
        p3.y = (points[chosen[2]].y);
        pass = join(p1,p2,p3, count/2);
        printf("Password is: %d\n", pass);
        FILE *file = fopen("password.txt", "r");
        if (file == NULL) {
            printf("Error opening file \n");
            return 1;
        }
        int real_pass;
        fscanf(file, "%d", &real_pass);
        fclose(file);
        
        if(pass == real_pass){
            printf("Computed password matches given password\n");
        }
        else{
            printf("Computed password does not match given password\n");
        }

        
    }
    else{
        printf("Invalid arguements\n");
    }




    


}

